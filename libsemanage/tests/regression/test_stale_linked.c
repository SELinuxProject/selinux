/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <ftw.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <semanage/semanage.h>

/*
 * A commit that does not rebuild the policy starts from the seusers and
 * users_extra records that the last rebuild saved in the .linked files. Check
 * that it does not bring back records of a module that is gone.
 */

static const char conf[] = "module-store = direct\n"
			   "disable-genhomedircon = true\n"
			   "[sefcontext_compile]\n"
			   "path = /bin/true\n"
			   "args = $@\n"
			   "[end]\n";

/* No selinuxuser and no userprefix statement: only the module has them. */
static char base[] =
	"(handleunknown allow)\n"
	"(mls true)\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(class file (read))\n"
	"(classorder (file))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(sidcontext kernel (system_u object_r kernel_t ((s0) (s0))))\n"
	"(typeattribute cil_gen_require)\n"
	"(roleattribute cil_gen_require)\n"
	"(type kernel_t)\n"
	"(type user_t)\n"
	"(type sysadm_t)\n"
	"(role object_r)\n"
	"(role user_r)\n"
	"(role sysadm_r)\n"
	"(roletype object_r kernel_t)\n"
	"(roletype user_r user_t)\n"
	"(roletype sysadm_r sysadm_t)\n"
	"(allow sysadm_t user_t (file (read)))\n"
	"(user system_u)\n"
	"(userrole system_u object_r)\n"
	"(userlevel system_u (s0))\n"
	"(userrange system_u ((s0) (s0)))\n"
	"(user user_u)\n"
	"(userrole user_u user_r)\n"
	"(userlevel user_u (s0))\n"
	"(userrange user_u ((s0) (s0)))\n"
	"(user sysadm_u)\n"
	"(userrole sysadm_u sysadm_r)\n"
	"(userlevel sysadm_u (s0))\n"
	"(userrange sysadm_u ((s0) (s0)))\n";

static char logins[] = "(selinuxuser alice sysadm_u ((s0) (s0)))\n"
		       "(userprefix sysadm_u sysadm)\n";

static char root[64];

static void make_dir(const char *name)
{
	char path[256];

	snprintf(path, sizeof(path), "%s%s", root, name);
	assert(mkdir(path, 0700) == 0);
}

static int remove_entry(const char *path, const struct stat *sb, int flag,
			struct FTW *ftw)
{
	(void)sb;
	(void)flag;
	(void)ftw;
	return remove(path);
}

#ifdef __GNUC__
__attribute__((format(printf, 3, 4)))
#endif
static void log_errors(void *arg, semanage_handle_t *sh, const char *fmt, ...)
{
	va_list ap;

	(void)arg;
	if (semanage_msg_get_level(sh) != SEMANAGE_MSG_ERR)
		return;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

static semanage_handle_t *connect_store(void)
{
	semanage_handle_t *sh = semanage_handle_create();

	assert(sh);
	semanage_msg_set_callback(sh, log_errors, NULL);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 0);
	semanage_set_check_contexts(sh, 0);
	semanage_set_store_root(sh, "");
	semanage_select_store(sh, "store", SEMANAGE_CON_DIRECT);
	assert(semanage_connect(sh) >= 0);
	return sh;
}

static void disconnect_store(semanage_handle_t *sh)
{
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
}

static semanage_handle_t *begin(void)
{
	semanage_handle_t *sh = connect_store();

	assert(semanage_begin_transaction(sh) >= 0);
	return sh;
}

static void commit(semanage_handle_t *sh)
{
	assert(semanage_commit(sh) >= 0);
	disconnect_store(sh);
}

static void install(semanage_handle_t *sh, const char *name, char *cil)
{
	int rc = semanage_module_install(sh, cil, strlen(cil), name, "cil");

	assert(rc >= 0);
}

static void map_login(semanage_handle_t *sh, const char *name,
		      const char *sename)
{
	semanage_seuser_key_t *key;
	semanage_seuser_t *seuser;

	assert(semanage_seuser_key_create(sh, name, &key) >= 0);
	assert(semanage_seuser_create(sh, &seuser) >= 0);
	assert(semanage_seuser_set_name(sh, seuser, name) >= 0);
	assert(semanage_seuser_set_sename(sh, seuser, sename) >= 0);
	assert(semanage_seuser_set_mlsrange(sh, seuser, "s0") >= 0);
	assert(semanage_seuser_modify_local(sh, key, seuser) >= 0);
	semanage_seuser_free(seuser);
	semanage_seuser_key_free(key);
}

static int login_exists(semanage_handle_t *sh, const char *name)
{
	semanage_seuser_key_t *key;
	int exists;

	assert(semanage_seuser_key_create(sh, name, &key) >= 0);
	assert(semanage_seuser_exists(sh, key, &exists) >= 0);
	semanage_seuser_key_free(key);
	return exists;
}

static int user_has_prefix(semanage_handle_t *sh, const char *name,
			   const char *prefix)
{
	semanage_user_key_t *key;
	semanage_user_t *user;
	int equal;

	assert(semanage_user_key_create(sh, name, &key) >= 0);
	assert(semanage_user_query(sh, key, &user) >= 0);
	equal = !strcmp(semanage_user_get_prefix(user), prefix);
	semanage_user_free(user);
	semanage_user_key_free(key);
	return equal;
}

/* The records of the module are there or not; the local one always is. */
static void check_records(int enabled)
{
	semanage_handle_t *sh = connect_store();

	assert(login_exists(sh, "alice") == enabled);
	assert(login_exists(sh, "__default__"));
	assert(user_has_prefix(sh, "sysadm_u", "sysadm") == enabled);
	disconnect_store(sh);
}

static void set_enabled(semanage_handle_t *sh, const char *name, int enabled)
{
	semanage_module_key_t *key;

	assert(semanage_module_key_create(sh, &key) == 0);
	assert(semanage_module_key_set_name(sh, key, name) == 0);
	assert(semanage_module_set_enabled(sh, key, enabled) == 0);
	semanage_module_key_destroy(sh, key);
	free(key);
}

static void run_case(int layered, int disable)
{
	static const char template[] = "/tmp/semanage-stale-linked-XXXXXX";
	semanage_handle_t *sh;
	char name[] = "logins";
	char path[256];
	FILE *fp;

	memcpy(root, template, sizeof(template));
	assert(mkdtemp(root));
	make_dir("/etc");
	make_dir("/etc/selinux");
	make_dir("/ro");
	snprintf(path, sizeof(path), "%s/etc/selinux/semanage.conf", root);
	fp = fopen(path, "w");
	assert(fp);
	if (layered)
		assert(fputs("ro-store-root = /ro\n", fp) >= 0);
	assert(fputs(conf, fp) >= 0);
	assert(fclose(fp) == 0);
	assert(semanage_set_root(root) == 0);

	/* The module is the only source of seusers and users_extra records. */
	sh = begin();
	install(sh, "base", base);
	install(sh, name, logins);
	commit(sh);
	sh = begin();
	map_login(sh, "__default__", "user_u");
	commit(sh);
	check_records(1);

	sh = begin();
	if (disable)
		set_enabled(sh, name, 0);
	else
		assert(semanage_module_remove(sh, name) >= 0);
	commit(sh);
	check_records(0);

	/* A change of local records only does not rebuild the policy. */
	sh = begin();
	map_login(sh, "bob", "user_u");
	commit(sh);
	check_records(0);

	/* Nor is there anything left after a rebuild. */
	sh = begin();
	semanage_set_rebuild(sh, 1);
	commit(sh);
	check_records(0);

	sh = begin();
	map_login(sh, "carol", "user_u");
	commit(sh);
	check_records(0);

	/* The records come back with the module, and stay. */
	sh = begin();
	if (disable)
		set_enabled(sh, name, 1);
	else
		install(sh, name, logins);
	commit(sh);
	check_records(1);

	sh = begin();
	map_login(sh, "dave", "user_u");
	commit(sh);
	check_records(1);

	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
}

int main(void)
{
	unsigned int cases = 0;

	/*
	 * With and without a read-only store root; remove or disable.
	 * libsemanage works out the paths of the store once in a process, so
	 * each case, which has a root of its own, runs in its own process.
	 */
	for (int layered = 0; layered < 2; layered++) {
		for (int disable = 0; disable < 2; disable++) {
			int status;
			pid_t pid;

			fflush(NULL);
			pid = fork();
			assert(pid >= 0);
			if (pid == 0) {
				run_case(layered, disable);
				exit(0);
			}
			assert(waitpid(pid, &status, 0) == pid);
			assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
			cases++;
		}
	}
	printf("Stale linked files: %u cases passed.\n", cases);
	return 0;
}
