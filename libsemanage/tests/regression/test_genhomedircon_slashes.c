/* SPDX-License-Identifier: CC0-1.0 */
/*
 * libselinux removes repeated and trailing slashes from every path it
 * looks up, so genhomedircon must not write them into the entries it
 * generates.  "useradd -D -b /srv/home/" stores HOME=/srv/home/ and
 * useradd then records homes such as /srv/home//carol.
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
#include <selinux/label.h>

#define MAX_ROOTS 2

static const char *useradd_home, *libuser_home, *passwd_home;
static unsigned calls;

char *__wrap_semanage_findval(const char *file, const char *key,
			      const char *sep);
char *__wrap_semanage_findval(const char *file, const char *key,
			      const char *sep)
{
	const char *value = NULL;

	(void)file;
	(void)sep;
	if (!strcmp(key, "HOME"))
		value = useradd_home;
	else if (!strcmp(key, "LU_HOMEDIRECTORY"))
		value = libuser_home;
	return value ? strdup(value) : NULL;
}

char *__wrap_semanage_findval_last(const char *file, const char *key,
				   const char *sep);
char *__wrap_semanage_findval_last(const char *file, const char *key,
				   const char *sep)
{
	return __wrap_semanage_findval(file, key, sep);
}

static struct passwd *carol(void)
{
	static char directory[256], name[] = "carol", shell[] = "/bin/bash";
	static struct passwd pw = { .pw_name = name,
				    .pw_uid = 1000,
				    .pw_gid = 1000,
				    .pw_shell = shell,
				    .pw_dir = directory };

	if (!passwd_home)
		return NULL;
	assert(strlen(passwd_home) < sizeof(directory));
	strcpy(directory, passwd_home);
	return &pw;
}

void __wrap_setpwent(void);
void __wrap_endpwent(void);
struct passwd *__wrap_getpwent(void);
int __wrap_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result);
void __wrap_setpwent(void)
{
	calls = 0;
}
void __wrap_endpwent(void)
{
}
struct passwd *__wrap_getpwent(void)
{
	return calls++ == 0 ? carol() : NULL;
}
int __wrap_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result)
{
	struct passwd *pw = carol();

	(void)buf;
	(void)buflen;
	*result = NULL;
	if (pw && !strcmp(name, pw->pw_name)) {
		*pwd = *pw;
		*result = pwd;
	}
	return 0;
}

FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode)
{
	if (!strcmp(path, PATH_SHELLS_FILE)) {
		FILE *fp = tmpfile();
		assert(fp);
		assert(fputs("/bin/bash\n", fp) >= 0);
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

int __wrap_sepol_context_check(sepol_handle_t *sh, const sepol_policydb_t *p,
			       const sepol_context_t *c);
int __wrap_sepol_context_check(sepol_handle_t *sh, const sepol_policydb_t *p,
			       const sepol_context_t *c)
{
	(void)sh;
	(void)p;
	(void)c;
	return 0;
}

static char root_template[] = "HOME_ROOT\t-d\tsystem_u:object_r:home_root_t:s0";
static char dir_template[] =
	"HOME_DIR/\\.ssh(/.*)?\tsystem_u:object_r:ssh_home_t:s0";

/* Write the entries of a home root the way write_context_file() does. */
static void write_home_root(genhomedircon_settings_t *s, FILE *fp,
			    const char *root)
{
	semanage_list_t root_tpl = { .data = root_template };
	semanage_list_t dir_tpl = { .data = dir_template };
	genhomedircon_user_entry_t *fallback = NULL;
	char home[256];
	int rc;

	snprintf(home, sizeof(home), "%s/%s", root, FALLBACK_NAME);
	rc = push_user_entry(&fallback, false, FALLBACK_NAME, FALLBACK_UIDGID,
			     FALLBACK_UIDGID, FALLBACK_SENAME, FALLBACK_PREFIX,
			     home, FALLBACK_LEVEL, FALLBACK_NAME, NULL);
	assert(rc == STATUS_SUCCESS);
	rc = write_home_dir_context(s, fp, &dir_tpl, fallback);
	assert(rc == STATUS_SUCCESS);
	rc = write_home_root_context(s, fp, &root_tpl, root);
	assert(rc == STATUS_SUCCESS);
	pop_user_entry(&fallback);
}

/* Write the entries of carol, who has a login mapping of her own. */
static void write_user(genhomedircon_settings_t *s, FILE *fp,
		       semanage_user_t *seuser, const char *home)
{
	semanage_list_t dir_tpl = { .data = dir_template };
	genhomedircon_user_entry_t *users = NULL;
	int rc;

	rc = add_user(s, &users, seuser, "carol", "staff_u", "carol");
	assert(rc == STATUS_SUCCESS);
	assert(!users == !home);
	if (!users)
		return;
	assert(!strcmp(users->home, home));
	rc = write_home_dir_context(s, fp, &dir_tpl, users);
	assert(rc == STATUS_SUCCESS);
	pop_user_entry(&users);
}

static void expect(struct selabel_handle *labels, const char *dir,
		   const char *name, int mode, const char *expected)
{
	char path[512], *context = NULL;

	snprintf(path, sizeof(path), "%s%s", dir, name);
	assert(selabel_lookup_raw(labels, &context, path, mode) == 0);
	if (strcmp(context, expected)) {
		fprintf(stderr, "%s: got %s, expected %s\n", path, context,
			expected);
		abort();
	}
	free(context);
}

int main(void)
{
	const struct {
		/* HOME=, LU_HOMEDIRECTORY= and the home of carol in passwd */
		const char *useradd, *libuser, *passwd;
		/* the home roots and the home of carol to generate */
		const char *roots[MAX_ROOTS], *home;
	} scenarios[] = {
		{ "/srv/home",
		  NULL,
		  "/srv/home/carol",
		  { "/srv/home" },
		  "/srv/home/carol" },
		{ "/srv/home/",
		  NULL,
		  "/srv/home//carol",
		  { "/srv/home" },
		  "/srv/home/carol" },
		{ "//srv///home//",
		  NULL,
		  "//srv/home///carol//",
		  { "/srv/home" },
		  "/srv/home/carol" },
		{ NULL,
		  "/srv/home/",
		  "/srv/home//carol",
		  { "/srv/home" },
		  "/srv/home/carol" },
		{ "/srv/home/", "/srv//home", NULL, { "/srv/home" }, NULL },
		{ "/home/",
		  NULL,
		  "/data//carol/",
		  { "/data", "/home" },
		  "/data/carol" },
		{ "/srv/home/",
		  "/home//",
		  NULL,
		  { "/home", "/srv/home" },
		  NULL },
		/* the root directory is not a home root, however spelled */
		{ "/", NULL, NULL, { "/home" }, NULL },
		{ "//", "///", "//carol", { "/home" }, "/carol" },
	};
	semanage_handle_t sh = { 0 };
	genhomedircon_settings_t s = { .usepasswd = 1, .h_semanage = &sh };
	semanage_user_t *seuser = NULL;
	unsigned i, j, nroots;

	sh.sepolh = sepol_handle_create();
	assert(sh.sepolh);
	assert(sepol_policydb_create(&s.policydb) == 0);
	assert(semanage_user_create(&sh, &seuser) == 0);

	for (i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
		char tmp[] = "/tmp/genhomedircon-slashes-XXXXXX";
		char fc[256];
		struct selinux_opt opt = { SELABEL_OPT_PATH, fc };
		struct selabel_handle *labels;
		semanage_list_t *homes = NULL, *h;
		FILE *fp;

		useradd_home = scenarios[i].useradd;
		libuser_home = scenarios[i].libuser;
		passwd_home = scenarios[i].passwd;

		assert(mkdtemp(tmp));
		snprintf(fc, sizeof(fc), "%s/fc", tmp);
		fp = fopen(fc, "we");
		assert(fp);
		assert(fputs("/.*\tsystem_u:object_r:default_t:s0\n", fp) >= 0);

		/* exactly the expected home roots, in their canonical form */
		assert(get_home_dirs(&s, &homes) == STATUS_SUCCESS);
		for (nroots = 0; nroots < MAX_ROOTS; nroots++) {
			const char *root = scenarios[i].roots[nroots];

			if (!root)
				break;
			assert(semanage_list_find(homes, root));
		}
		for (h = homes, j = 0; h; h = h->next, j++)
			write_home_root(&s, fp, h->data);
		assert(j == nroots);
		semanage_list_destroy(&homes);

		write_user(&s, fp, seuser, scenarios[i].home);
		assert(fclose(fp) == 0);

		/* what libselinux makes of the generated entries */
		labels = selabel_open(SELABEL_CTX_FILE, &opt, 1);
		assert(labels);
		expect(labels, "/", "", S_IFDIR,
		       "system_u:object_r:default_t:s0");
		for (j = 0; j < nroots; j++) {
			const char *root = scenarios[i].roots[j];

			expect(labels, root, "", S_IFDIR,
			       "system_u:object_r:home_root_t:s0");
			expect(labels, root, "/dave/.ssh/id_ed25519", S_IFREG,
			       "user_u:object_r:ssh_home_t:s0");
		}
		if (scenarios[i].home) {
			/* as recorded in passwd and as generated */
			expect(labels, scenarios[i].passwd, "/.ssh/id_ed25519",
			       S_IFREG, "staff_u:object_r:ssh_home_t:s0");
			expect(labels, scenarios[i].home, "/.ssh/id_ed25519",
			       S_IFREG, "staff_u:object_r:ssh_home_t:s0");
		}
		selabel_close(labels);
		assert(unlink(fc) == 0 && rmdir(tmp) == 0);
	}

	semanage_user_free(seuser);
	sepol_policydb_free(s.policydb);
	sepol_handle_destroy(sh.sepolh);
	printf("genhomedircon slashes: %u scenarios passed\n", i);
	return 0;
}
