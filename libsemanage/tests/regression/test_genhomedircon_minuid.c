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

/* One account on each side of every minimum uid the scenarios expect. */
static const uid_t uids[] = { 499, 500, 999, 1000, 1999, 2000 };
#define NUIDS (sizeof(uids) / sizeof(uids[0]))

static const char *login_defs, *libuser;
static unsigned calls;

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
	static char directory[64], name[] = "account", shell[] = "/bin/bash";
	static struct passwd pw = { .pw_name = name,
				    .pw_shell = shell,
				    .pw_dir = directory };
	if (calls >= NUIDS)
		return NULL;
	pw.pw_uid = pw.pw_gid = uids[calls++];
	snprintf(directory, sizeof(directory), "/uid%u/home",
		 (unsigned)pw.pw_uid);
	return &pw;
}

FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode)
{
	const char *text;
	FILE *fp;

	if (!strcmp(path, PATH_SHELLS_FILE))
		text = "/bin/bash\n";
	else if (!strcmp(path, PATH_ETC_LOGIN_DEFS))
		text = login_defs;
	else if (!strcmp(path, PATH_ETC_LIBUSER))
		text = libuser;
	else if (!strcmp(path, PATH_ETC_USERADD))
		text = NULL;
	else
		return __real_fopen(path, mode);

	if (!text) {
		errno = ENOENT;
		return NULL;
	}
	fp = tmpfile();
	assert(fp && fputs(text, fp) >= 0);
	rewind(fp);
	return fp;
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
	const struct {
		const char *login_defs, *libuser;
		uid_t minuid, maxuid;
	} scenarios[] = {
		/* UID_MIN is used as it is */
		{ "UID_MIN 1000\nUID_MAX 60000\n", NULL, 1000, 60000 },
		{ "UID_MIN 500\nUID_MAX 60000\n", NULL, 500, 60000 },
		{ "UID_MIN 2000\nUID_MAX 60000\n", NULL, 2000, 60000 },
		{ "UID_MIN 1000\n", "LU_UIDNUMBER = 500\n", 1000, 60000 },
		{ "UID_MIN 500\n", "LU_UIDNUMBER = 2000\n", 500, 60000 },
		/* white space after a number is not part of the value */
		{ "UID_MIN 1000 \nUID_MAX 60000\n", NULL, 1000, 60000 },
		{ "UID_MIN 2000 \nUID_MAX 60000\n", NULL, 2000, 60000 },
		{ "UID_MIN\t2000\t \nUID_MAX 60000\n", NULL, 2000, 60000 },
		{ "UID_MIN 2000\r\nUID_MAX 60000\r\n", NULL, 2000, 60000 },
		{ "UID_MIN 500\nUID_MAX 1500 \n", NULL, 500, 1500 },
		{ NULL, "LU_UIDNUMBER = 2000 \n", 2000, FALLBACK_MAXUID },
		/* anything else after it is: LU_UIDNUMBER stands in */
		{ "UID_MIN 1000 users\n", "LU_UIDNUMBER = 2000\n", 2000,
		  FALLBACK_MAXUID },
		{ "UID_MIN 1000x\n", "LU_UIDNUMBER = 2000\n", 2000,
		  FALLBACK_MAXUID },
		{ "UID_MIN  \n", "LU_UIDNUMBER = 2000\n", 2000,
		  FALLBACK_MAXUID },
		{ "UID_MIN 500\nUID_MAX 1500 users\n", NULL, 500,
		  FALLBACK_MAXUID },
		/* no UID_MIN */
		{ NULL, "LU_UIDNUMBER = 2000\n", 2000, FALLBACK_MAXUID },
		{ "UID_MAX 60000\n", "LU_UIDNUMBER = 500\n", 500, 60000 },
	};
	semanage_handle_t sh = { 0 };
	unsigned cases = 0;

	assert(FALLBACK_MAXUID == 60000);
	for (unsigned i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]);
	     i++) {
		genhomedircon_settings_t s = { .usepasswd = 1,
					       .h_semanage = &sh };
		semanage_list_t *homes = NULL;

		login_defs = scenarios[i].login_defs;
		libuser = scenarios[i].libuser;
		assert(get_home_dirs(&s, &homes) == STATUS_SUCCESS && homes);
		assert(semanage_list_find(homes, PATH_DEFAULT_HOME));
		for (unsigned u = 0; u < NUIDS; u++) {
			char parent[64];

			snprintf(parent, sizeof(parent), "/uid%u",
				 (unsigned)uids[u]);
			assert(!!semanage_list_find(homes, parent) ==
			       (uids[u] >= scenarios[i].minuid &&
				uids[u] <= scenarios[i].maxuid));
		}
		semanage_list_destroy(&homes);
		cases++;
	}
	printf("genhomedircon minimum uid: %u cases passed\n", cases);
	return 0;
}
