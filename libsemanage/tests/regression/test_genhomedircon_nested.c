/* SPDX-License-Identifier: CC0-1.0 */
/*
 * The parent of a home directory that passwd names becomes a home root, but
 * not where it is the home directory of another user that is labeled as one,
 * or inside of it.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#ifndef GENERATOR_SOURCE
#define GENERATOR_SOURCE "../../src/genhomedircon.c"
#endif
#include GENERATOR_SOURCE

#define MAX_ACCOUNTS 4
#define MAX_ROOTS 4

struct account {
	const char *home;
	uid_t uid;
	const char *shell;
};

static const struct account *accounts;
/* A directory that the policy has a file context for */
static const char *conflict;
static unsigned calls;

char *__wrap_semanage_findval(const char *file, const char *key,
			      const char *sep);
char *__wrap_semanage_findval(const char *file, const char *key,
			      const char *sep)
{
	(void)file;
	(void)sep;
	return !strcmp(key, "HOME") ? strdup("/home") : NULL;
}

char *__wrap_semanage_findval_last(const char *file, const char *key,
				   const char *sep);
char *__wrap_semanage_findval_last(const char *file, const char *key,
				   const char *sep)
{
	return __wrap_semanage_findval(file, key, sep);
}

void __wrap_setpwent(void);
void __wrap_endpwent(void);
struct passwd *__wrap_getpwent(void);
void __wrap_setpwent(void)
{
	calls = 0;
}
void __wrap_endpwent(void)
{
}
struct passwd *__wrap_getpwent(void)
{
	static char directory[64], name[16], shell[32];
	static struct passwd pw = { .pw_name = name,
				    .pw_shell = shell,
				    .pw_dir = directory };

	if (calls >= MAX_ACCOUNTS || !accounts[calls].home)
		return NULL;
	assert(strlen(accounts[calls].home) < sizeof(directory));
	strcpy(directory, accounts[calls].home);
	strcpy(shell, accounts[calls].shell);
	snprintf(name, sizeof(name), "user%u", calls);
	pw.pw_uid = accounts[calls].uid;
	pw.pw_gid = accounts[calls].uid;
	calls++;
	return &pw;
}

FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode)
{
	bool is_shells = !strcmp(path, PATH_SHELLS_FILE);

	if (is_shells || !strcmp(path, PATH_ETC_LOGIN_DEFS) ||
	    !strcmp(path, PATH_ETC_LIBUSER)) {
		FILE *fp = tmpfile();
		assert(fp);
		assert(fputs(is_shells ? "/bin/bash\n" :
					 "UID_MIN 1000\nUID_MAX 60000\n",
			     fp) >= 0);
		rewind(fp);
		return fp;
	}
	return __real_fopen(path, mode);
}

int __wrap_stat(const char *path, struct stat *sb);
int __real_stat(const char *path, struct stat *sb);
int __wrap_stat(const char *path, struct stat *sb)
{
	if (!strcmp(path, PATH_EXPORT_HOME)) {
		errno = ENOENT;
		return -1;
	}
	return __real_stat(path, sb);
}

int __wrap_semanage_fcontext_iterate(semanage_handle_t *sh,
				     int (*fn)(const semanage_fcontext_t *,
					       void *),
				     void *arg);
int __wrap_semanage_fcontext_iterate(semanage_handle_t *sh,
				     int (*fn)(const semanage_fcontext_t *,
					       void *),
				     void *arg)
{
	fc_match_handle_t *match = arg;

	(void)sh;
	(void)fn;
	if (conflict && !strcmp(match->dir, conflict))
		match->matched = 1;
	return 0;
}

#define BASH "/bin/bash"
#define NOLOGIN "/sbin/nologin"

int main(void)
{
	/* /home is the configured home root in every case */
	static const struct {
		struct account accounts[MAX_ACCOUNTS];
		const char *conflict;
		const char *roots[MAX_ROOTS];
	} scenarios[] = {
		/* a home inside of another: its parent is no root */
		{ { { "/home/alice", 1000, BASH },
		    { "/home/alice/app", 1001, BASH } },
		  NULL,
		  { "/home" } },
		/* ... whichever account comes first */
		{ { { "/home/alice/app", 1001, BASH },
		    { "/home/alice", 1000, BASH } },
		  NULL,
		  { "/home" } },
		/* ... and at any depth */
		{ { { "/home/alice", 1000, BASH },
		    { "/home/alice/apps/app", 1001, BASH },
		    { "/home/alice/apps/web/site", 1002, BASH } },
		  NULL,
		  { "/home" } },
		{ { { "/srv/users/alice", 1000, BASH },
		    { "/srv/users/alice/app", 1001, BASH },
		    { "/srv/users/alice/app/sub", 1002, BASH } },
		  NULL,
		  { "/home", "/srv/users" } },
		/* beside the outer home, not inside of it */
		{ { { "/srv/users/alice", 1000, BASH },
		    { "/srv/users/alice2/app", 1001, BASH } },
		  NULL,
		  { "/home", "/srv/users", "/srv/users/alice2" } },
		/* no other user has the parent as its home */
		{ { { "/srv/team/alice", 1000, BASH },
		    { "/srv/team/bob", 1001, BASH } },
		  NULL,
		  { "/home", "/srv/team" } },
		/*
		 * An account that gives no home root has no home that is
		 * labeled as one: the homes inside of it keep their root.
		 */
		{ { { "/opt/app", 200, BASH },
		    { "/opt/app/deploy", 1000, BASH } },
		  NULL,
		  { "/home", "/opt/app" } },
		{ { { "/opt/app", 1001, NOLOGIN },
		    { "/opt/app/deploy", 1000, BASH } },
		  NULL,
		  { "/home", "/opt/app" } },
		{ { { "/opt/app", 200001, NOLOGIN },
		    { "/opt/app/deploy", 1000, BASH } },
		  NULL,
		  { "/home", "/opt/app" } },
		/* so does a home whose own root the policy labels ... */
		{ { { "/opt/app", 1001, BASH },
		    { "/opt/app/deploy", 1000, BASH } },
		  "/opt",
		  { "/home", "/opt/app" } },
		/* ... and a home directly in the root directory */
		{ { { "/data", 1001, BASH }, { "/data/bob", 1000, BASH } },
		  NULL,
		  { "/home", "/data" } },
		/* the home in that root is labeled as one again */
		{ { { "/opt/app", 1001, BASH },
		    { "/opt/app/deploy", 1000, BASH },
		    { "/opt/app/deploy/ci", 1002, BASH } },
		  "/opt",
		  { "/home", "/opt/app" } },
	};
	semanage_handle_t sh = { 0 };
	genhomedircon_settings_t s = { .usepasswd = 1, .h_semanage = &sh };
	unsigned cases = 0;

	for (unsigned i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]);
	     i++) {
		semanage_list_t *homes = NULL, *h;
		unsigned found = 0, wanted = 0;

		accounts = scenarios[i].accounts;
		conflict = scenarios[i].conflict;
		assert(get_home_dirs(&s, &homes) == STATUS_SUCCESS);
		for (unsigned j = 0; j < MAX_ROOTS && scenarios[i].roots[j];
		     j++) {
			wanted++;
			if (!semanage_list_find(homes, scenarios[i].roots[j])) {
				fprintf(stderr, "case %u: %s is missing\n", i,
					scenarios[i].roots[j]);
				assert(0);
			}
		}
		for (h = homes; h; h = h->next)
			found++;
		if (found != wanted) {
			for (h = homes; h; h = h->next)
				fprintf(stderr, "case %u: has %s\n", i,
					h->data);
			assert(0);
		}
		semanage_list_destroy(&homes);
		cases++;
	}
	printf("genhomedircon nested homes: %u cases passed\n", cases);
	return 0;
}
