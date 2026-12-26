/* SPDX-License-Identifier: CC0-1.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <paths.h>
#ifndef GENERATOR_SOURCE
#define GENERATOR_SOURCE "../../src/genhomedircon.c"
#endif
#include GENERATOR_SOURCE

#define SHELLS _PATH_BSHELL "\n/bin/bash\n" PATH_NOLOGIN_SHELL "\n"

static const char *login_shell;
static const char *shells_file;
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
	(void)file;
	(void)key;
	(void)sep;
	return NULL;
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
	static char shell[64], name[] = "judy", directory[] = "/srv/court/judy";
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
	if (!strcmp(path, PATH_SHELLS_FILE)) {
		FILE *fp;
		if (!shells_file) {
			errno = ENOENT;
			return NULL;
		}
		fp = tmpfile();
		assert(fp);
		assert(fputs(shells_file, fp) >= 0);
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
	/* NULL shells: no /etc/shells, the built-in list is used */
	const struct {
		const char *shell, *shells;
		bool home_root;
	} scenarios[] = {
		{ _PATH_BSHELL, SHELLS, true },
		{ "", SHELLS, true },
		{ "", NULL, true },
		{ "", "/bin/bash\n", false },
		{ PATH_NOLOGIN_SHELL, SHELLS, false },
		{ "/bin/false", SHELLS, false },
	};
	semanage_handle_t sh = { 0 };
	unsigned cases = 0;
	for (unsigned i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]);
	     i++) {
		genhomedircon_settings_t s = { .usepasswd = 1,
					       .h_semanage = &sh };
		semanage_list_t *homes = NULL;
		login_shell = scenarios[i].shell;
		shells_file = scenarios[i].shells;
		assert(get_home_dirs(&s, &homes) == STATUS_SUCCESS && homes);
		assert(semanage_list_find(homes, "/home"));
		assert(!!semanage_list_find(homes, "/srv/court") ==
		       scenarios[i].home_root);
		semanage_list_destroy(&homes);
		cases++;
	}
	printf("genhomedircon empty shell: %u cases passed\n", cases);
	return 0;
}
