/* SPDX-License-Identifier: CC0-1.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <ftw.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <semanage/semanage.h>

/* The base module maps the login alice to staff_u. */
static char base_cil[] =
	"(handleunknown deny) (mls false) "
	"(sid kernel) (sidorder (kernel)) "
	"(sensitivity s0) (sensitivityorder (s0)) "
	"(role test_r) (type test_t) (roletype test_r test_t) "
	"(user user_u) (userrole user_u test_r) "
	"(userlevel user_u (s0)) (userrange user_u ((s0) (s0))) "
	"(user staff_u) (userrole staff_u test_r) "
	"(userlevel staff_u (s0)) (userrange staff_u ((s0) (s0))) "
	"(user sysadm_u) (userrole sysadm_u test_r) "
	"(userlevel sysadm_u (s0)) (userrange sysadm_u ((s0) (s0))) "
	"(sidcontext kernel (user_u test_r test_t ((s0) (s0)))) "
	"(class file (read write)) (classorder (file)) "
	"(allow test_t self (file (read))) "
	"(selinuxuserdefault user_u ((s0) (s0))) "
	"(selinuxuser alice staff_u ((s0) (s0))) ";

/* A second module maps the same login to sysadm_u. */
static char site_cil[] = "(selinuxuser alice sysadm_u ((s0) (s0)))";

static const char conf[] = "disable-genhomedircon = true\n"
			   "relabel_store = false\n"
			   "[sefcontext_compile]\n"
			   "path = /bin/true\n"
			   "args = $@\n"
			   "[end]\n";

static char root[] = "/tmp/semanage-seuser-XXXXXX";

/* Keep semanage_seuser_modify_local() from sending audit records. */
int __wrap_audit_open(void);

int __wrap_audit_open(void)
{
	errno = EAFNOSUPPORT;
	return -1;
}

static void quiet(void *varg, semanage_handle_t *handle, const char *fmt, ...)
{
	(void)varg;
	(void)handle;
	(void)fmt;
}

static void make_dir(const char *name)
{
	char path[256];

	snprintf(path, sizeof(path), "%s%s", root, name);
	assert(mkdir(path, 0700) == 0);
}

static int remove_entry(const char *path, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

static semanage_handle_t *connect_store(void)
{
	semanage_handle_t *sh = semanage_handle_create();

	assert(sh);
	semanage_msg_set_callback(sh, quiet, NULL);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 0);
	semanage_set_check_contexts(sh, 0);
	semanage_select_store(sh, "store", SEMANAGE_CON_DIRECT);
	assert(semanage_connect(sh) >= 0);
	return sh;
}

static void disconnect_store(semanage_handle_t *sh)
{
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
}

/* Whether semanage_seuser_query() reports sename for alice. */
static bool queried(semanage_handle_t *sh, const char *sename)
{
	semanage_seuser_key_t *key;
	semanage_seuser_t *seuser;
	bool match;

	assert(semanage_seuser_key_create(sh, "alice", &key) >= 0);
	assert(semanage_seuser_query(sh, key, &seuser) >= 0);
	match = !strcmp(semanage_seuser_get_sename(seuser), sename);
	semanage_seuser_free(seuser);
	semanage_seuser_key_free(key);
	return match;
}

/* How many lines of the installed seusers file map alice to sename. */
static unsigned installed(const char *sename)
{
	char path[256], line[256], expected[256];
	unsigned count = 0;
	FILE *fp;

	snprintf(path, sizeof(path), "%s/etc/selinux/store/seusers", root);
	snprintf(expected, sizeof(expected), "alice:%s\n", sename);
	fp = fopen(path, "r");
	assert(fp);
	while (fgets(line, sizeof(line), fp))
		count += !strcmp(line, expected);
	assert(fclose(fp) == 0);
	return count;
}

int main(void)
{
	char path[256];
	semanage_seuser_key_t *key;
	semanage_seuser_t *seuser;
	semanage_handle_t *sh;
	FILE *fp;

	assert(mkdtemp(root));
	make_dir("/etc");
	make_dir("/etc/selinux");
	make_dir("/var");
	make_dir("/var/lib");
	make_dir("/var/lib/selinux");
	snprintf(path, sizeof(path), "%s/etc/selinux/semanage.conf", root);
	fp = fopen(path, "w");
	assert(fp);
	assert(fputs(conf, fp) >= 0);
	assert(fclose(fp) == 0);
	assert(semanage_set_root(root) == 0);

	/* Both modules contribute a line for alice. */
	sh = connect_store();
	assert(semanage_begin_transaction(sh) >= 0);
	assert(semanage_module_install(sh, base_cil, strlen(base_cil), "base",
				       "cil") >= 0);
	assert(semanage_module_install(sh, site_cil, strlen(site_cil), "site",
				       "cil") >= 0);
	assert(semanage_commit(sh) >= 0);
	disconnect_store(sh);
	assert(installed("sysadm_u") == 1 && installed("staff_u") == 1);

	/* A query reports the first one, which is what logins use. */
	sh = connect_store();
	assert(queried(sh, "sysadm_u"));

	/* A local change replaces both. */
	assert(semanage_begin_transaction(sh) >= 0);
	assert(semanage_seuser_key_create(sh, "alice", &key) >= 0);
	assert(semanage_seuser_create(sh, &seuser) >= 0);
	assert(semanage_seuser_set_name(sh, seuser, "alice") >= 0);
	assert(semanage_seuser_set_sename(sh, seuser, "user_u") >= 0);
	assert(semanage_seuser_modify_local(sh, key, seuser) >= 0);
	semanage_seuser_free(seuser);
	semanage_seuser_key_free(key);
	assert(semanage_commit(sh) >= 0);
	disconnect_store(sh);
	assert(installed("user_u") == 2);
	assert(installed("sysadm_u") == 0 && installed("staff_u") == 0);

	sh = connect_store();
	assert(queried(sh, "user_u"));
	disconnect_store(sh);

	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("Duplicate login mappings: local change replaces both.\n");
	return 0;
}
