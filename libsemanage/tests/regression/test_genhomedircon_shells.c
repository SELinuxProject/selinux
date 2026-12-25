/* SPDX-License-Identifier: CC0-1.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#ifndef GENERATOR_SOURCE
#define GENERATOR_SOURCE "../../src/genhomedircon.c"
#endif
#include GENERATOR_SOURCE

/* NULL: no shells file at all */
static const char *shells_file;
static const char *login_shell;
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
	static char directory[] = "/srv/alice", name[] = "alice", shell[64];
	static struct passwd pw = { .pw_name = name,
				    .pw_uid = 1000,
				    .pw_gid = 1000,
				    .pw_shell = shell,
				    .pw_dir = directory };
	assert(strlen(login_shell) < sizeof(shell));
	strcpy(shell, login_shell);
	return calls++ == 0 ? &pw : NULL;
}

FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode)
{
	bool is_shells = !strcmp(path, PATH_SHELLS_FILE);

	if (is_shells && !shells_file) {
		errno = ENOENT;
		return NULL;
	}
	if (is_shells || !strcmp(path, PATH_ETC_LOGIN_DEFS) ||
	    !strcmp(path, PATH_ETC_LIBUSER)) {
		FILE *fp = tmpfile();
		assert(fp);
		assert(fputs(is_shells ? shells_file :
					 "UID_MIN 100\nUID_MAX 60000\n",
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
	(void)sh;
	(void)fn;
	(void)arg;
	return 0;
}

int main(void)
{
	/*
	 * alice's home is /srv/alice: /srv becomes a home root only if her
	 * login shell is an entry of the shells file.
	 */
	const struct {
		const char *shells, *login_shell;
		bool listed;
	} scenarios[] = {
		/* the entry alone */
		{ "/usr/bin/dash\n", "/usr/bin/dash", true },
		{ "/usr/bin/dash", "/usr/bin/dash", true },
		{ "/bin/sh\n/usr/bin/dash\n/bin/bash\n", "/usr/bin/dash",
		  true },
		/* the entry ends at a comment or at white space */
		{ "/usr/bin/dash  # build team\n", "/usr/bin/dash", true },
		{ "/usr/bin/dash#build team\n", "/usr/bin/dash", true },
		{ "/usr/bin/dash \n", "/usr/bin/dash", true },
		{ "/usr/bin/dash\t\n", "/usr/bin/dash", true },
		{ "/usr/bin/dash\r\n", "/usr/bin/dash", true },
		{ "/usr/bin/dash /bin/bash\n", "/usr/bin/dash", true },
		{ "/usr/bin/dash /bin/bash\n", "/bin/bash", false },
		{ "/usr/bin/dash  # build team\n",
		  "/usr/bin/dash  # build team", false },
		/* the entry starts at the first slash */
		{ "  /usr/bin/dash\n", "/usr/bin/dash", true },
		{ "\t/usr/bin/dash\n", "/usr/bin/dash", true },
		{ "# valid login shells\n\n/usr/bin/dash\n", "/usr/bin/dash",
		  true },
		/* comments and other shells are no entry for this one */
		{ "#/usr/bin/dash\n", "/usr/bin/dash", false },
		{ "# /usr/bin/dash\n", "/usr/bin/dash", false },
		{ "#/usr/bin/dash\n", "#/usr/bin/dash", false },
		{ "/usr/bin/dashboard\n", "/usr/bin/dash", false },
		{ "/usr/bin/da sh\n", "/usr/bin/dash", false },
		{ "/bin/bash\n", "/usr/bin/dash", false },
		/* nologin stays left out */
		{ "/sbin/nologin\n", "/sbin/nologin", false },
		{ "/sbin/nologin # no login\n", "/sbin/nologin", false },
		{ " /usr/sbin/nologin\n", "/usr/sbin/nologin", false },
		/* a file without any entry is no error */
		{ "", "/usr/bin/dash", false },
		{ "\n", "/usr/bin/dash", false },
		{ "# valid login shells\n", "/usr/bin/dash", false },
		{ "/sbin/nologin\n", "/usr/bin/dash", false },
		/* no file: the built-in list */
		{ NULL, "/bin/bash", true },
		{ NULL, "/usr/bin/dash", false },
	};
	semanage_handle_t sh = { 0 };
	genhomedircon_settings_t s = { .usepasswd = 1, .h_semanage = &sh };
	unsigned cases = 0;

	for (unsigned i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]);
	     i++) {
		semanage_list_t *homes = NULL;

		shells_file = scenarios[i].shells;
		login_shell = scenarios[i].login_shell;
		assert(get_home_dirs(&s, &homes) == STATUS_SUCCESS);
		assert(semanage_list_find(homes, "/home"));
		assert(!!semanage_list_find(homes, "/srv") ==
		       scenarios[i].listed);
		semanage_list_destroy(&homes);
		cases++;
	}
	printf("genhomedircon shells file: %u cases passed\n", cases);
	return 0;
}
