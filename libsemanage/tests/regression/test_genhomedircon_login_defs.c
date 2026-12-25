/* SPDX-License-Identifier: CC0-1.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include "../../src/genhomedircon.c"

static const char *login_defs, *useradd;
static unsigned calls, cases;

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
	static char name[] = "deploy", shell[] = "/bin/bash";
	static char directory[] = "/opt/app/deploy";
	static struct passwd pw = { .pw_name = name,
				    .pw_uid = 1500,
				    .pw_gid = 1500,
				    .pw_shell = shell,
				    .pw_dir = directory };
	return calls++ == 0 ? &pw : NULL;
}

FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode)
{
	const char *text = NULL;

	if (!strcmp(path, PATH_SHELLS_FILE))
		text = "/bin/bash\n";
	else if (!strcmp(path, PATH_ETC_LOGIN_DEFS))
		text = login_defs;
	else if (!strcmp(path, PATH_ETC_USERADD))
		text = useradd;
	else if (!strcmp(path, PATH_ETC_LIBUSER))
		text = "";
	if (text) {
		FILE *fp = tmpfile();
		assert(fp);
		assert(fputs(text, fp) >= 0);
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

/*
 * Whether `root` is a home root when /etc/login.defs contains `defs` and
 * /etc/default/useradd contains `defaults`.  The only account is deploy, with
 * uid 1500, a login shell and the home directory /opt/app/deploy.
 */
static bool home_root(const char *defs, const char *defaults, const char *root)
{
	semanage_handle_t sh = { 0 };
	genhomedircon_settings_t s = { .usepasswd = 1, .h_semanage = &sh };
	semanage_list_t *homes = NULL;
	bool listed;

	login_defs = defs;
	useradd = defaults;
	assert(get_home_dirs(&s, &homes) == STATUS_SUCCESS && homes);
	listed = semanage_list_find(homes, root) != NULL;
	semanage_list_destroy(&homes);
	cases++;
	return listed;
}

int main(void)
{
	/* One line for each setting. */
	assert(home_root("UID_MIN 1000\n", "", "/opt/app"));
	assert(!home_root("UID_MIN 5000\n", "", "/opt/app"));
	assert(!home_root("UID_MAX 1400\n", "", "/opt/app"));
	assert(home_root("", "HOME=/srv\n", "/srv"));

	/* The shadow tools use the last line that gives a variable a value. */
	assert(!home_root("UID_MIN 1000\nUID_MIN 5000\n", "", "/opt/app"));
	assert(home_root("UID_MIN 5000\nUID_MIN 1000\n", "", "/opt/app"));
	assert(!home_root("UID_MIN\t 1000\nUID_MIN\t 5000\n", "", "/opt/app"));
	assert(!home_root("UID_MAX 60000\nUID_MAX 1400\n", "", "/opt/app"));
	assert(home_root("UID_MAX 1400\nUID_MAX 60000\n", "", "/opt/app"));
	assert(home_root("", "HOME=/home\nHOME=/srv\n", "/srv"));
	assert(!home_root("", "HOME=/home\nHOME=/srv\n", "/home"));
	assert(!home_root("", "HOME=/srv\nHOME=/home\n", "/srv"));

	/* They skip a line that gives it none. */
	assert(!home_root("UID_MIN 5000\nUID_MIN\n", "", "/opt/app"));
	assert(!home_root("UID_MIN\nUID_MIN 5000\n", "", "/opt/app"));

	/* A longer name that begins with the same letters is not the variable. */
	assert(!home_root("UID_MIN 5000\nUID_MINIMUM 1000\n", "", "/opt/app"));
	assert(home_root("", "HOME=/srv\nHOMES=/home\n", "/srv"));

	printf("genhomedircon login.defs: %u cases passed\n", cases);
	return 0;
}
