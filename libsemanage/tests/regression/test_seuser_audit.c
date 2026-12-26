/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <ftw.h>
#include <libaudit.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <selinux/selinux.h>
#include <sepol/cil/cil.h>
#include <semanage/semanage.h>

#define AUDIT_FD 1000

/* SELinux user staff_u and a single sensitivity: the range s0-s1 is invalid. */
static const char policy[] =
	"(handleunknown allow)(mls true)(sensitivity s0)(sensitivityorder (s0))"
	"(user system_u)(user staff_u)"
	"(role object_r)(role system_r)(role staff_r)"
	"(userrole system_u object_r)(userrole system_u system_r)"
	"(userrole staff_u object_r)(userrole staff_u staff_r)"
	"(userlevel system_u (s0))(userlevel staff_u (s0))"
	"(userrange system_u ((s0) (s0)))(userrange staff_u ((s0) (s0)))"
	"(userprefix system_u user)(userprefix staff_u staff)"
	"(selinuxuserdefault system_u ((s0) (s0)))"
	"(type kernel_t)(roletype system_r kernel_t)(roletype staff_r kernel_t)"
	"(roletype object_r kernel_t)(sid kernel)(sidorder (kernel))"
	"(sidcontext kernel (system_u system_r kernel_t ((s0) (s0))))"
	"(class file (read))(classorder (file))"
	"(allow kernel_t self (file (read)))";

static const char conf[] = "module-store = direct\n"
			   "disable-genhomedircon = true\n"
			   "[sefcontext_compile]\npath = /bin/true\n[end]\n";

static int audit_errno;
static int audit_fds;
static unsigned records;
static struct {
	int type;
	char name[32];
	char range[32];
	int result;
} last;

int __wrap_audit_open(void);
int __wrap_audit_open(void)
{
	if (audit_errno) {
		errno = audit_errno;
		return -1;
	}
	audit_fds++;
	return AUDIT_FD;
}

void __wrap_audit_close(int fd);
void __wrap_audit_close(int fd)
{
	if (fd < 0)
		return;
	assert(fd == AUDIT_FD);
	audit_fds--;
}

int __wrap_audit_log_semanage_message(
	int fd, int type, const char *pgname, const char *op, const char *name,
	unsigned int id, const char *new_seuser, const char *new_role,
	const char *new_range, const char *old_seuser, const char *old_role,
	const char *old_range, const char *host, const char *addr,
	const char *tty, int result);
int __wrap_audit_log_semanage_message(
	int fd, int type, const char *pgname, const char *op, const char *name,
	unsigned int id, const char *new_seuser, const char *new_role,
	const char *new_range, const char *old_seuser, const char *old_role,
	const char *old_range, const char *host, const char *addr,
	const char *tty, int result)
{
	(void)pgname;
	(void)id;
	(void)new_seuser;
	(void)new_role;
	(void)old_seuser;
	(void)old_role;
	(void)old_range;
	(void)host;
	(void)addr;
	(void)tty;
	assert(fd == AUDIT_FD && op && name);
	records++;
	last.type = type;
	last.result = result;
	snprintf(last.name, sizeof(last.name), "%s", name);
	snprintf(last.range, sizeof(last.range), "%s",
		 new_range ? new_range : "");
	return 0;
}

static void quiet(void *arg, semanage_handle_t *sh, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));
static void quiet(void *arg, semanage_handle_t *sh, const char *fmt, ...)
{
	(void)arg;
	(void)sh;
	(void)fmt;
}

static int quiet_selinux(int type, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));
static int quiet_selinux(int type, const char *fmt, ...)
{
	(void)type;
	(void)fmt;
	return 0;
}

static void quiet_cil(int level, const char *msg)
{
	(void)level;
	(void)msg;
}

static int remove_entry(const char *path, const struct stat *sb, int flag,
			struct FTW *ftw)
{
	(void)sb;
	(void)flag;
	(void)ftw;
	return remove(path);
}

static semanage_handle_t *connect_store(int transaction)
{
	semanage_handle_t *sh = semanage_handle_create();
	assert(sh);
	semanage_msg_set_callback(sh, quiet, NULL);
	semanage_select_store(sh, "test", SEMANAGE_CON_DIRECT);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 0);
	semanage_set_check_contexts(sh, 0);
	assert(semanage_connect(sh) >= 0);
	if (transaction)
		assert(semanage_begin_transaction(sh) >= 0);
	return sh;
}

static void disconnect_store(semanage_handle_t *sh)
{
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
}

static int map_login(semanage_handle_t *sh, const char *name, const char *range)
{
	semanage_seuser_t *seuser;
	semanage_seuser_key_t *key;
	int rc;

	assert(semanage_seuser_create(sh, &seuser) >= 0);
	assert(semanage_seuser_set_name(sh, seuser, name) >= 0);
	assert(semanage_seuser_set_sename(sh, seuser, "staff_u") >= 0);
	assert(semanage_seuser_set_mlsrange(sh, seuser, range) >= 0);
	assert(semanage_seuser_key_extract(sh, seuser, &key) >= 0);
	rc = semanage_seuser_modify_local(sh, key, seuser);
	semanage_seuser_key_free(key);
	semanage_seuser_free(seuser);
	return rc;
}

static int unmap_login(semanage_handle_t *sh, const char *name)
{
	semanage_seuser_key_t *key;
	int rc;

	assert(semanage_seuser_key_create(sh, name, &key) >= 0);
	rc = semanage_seuser_del_local(sh, key);
	semanage_seuser_key_free(key);
	return rc;
}

static int mapped(const char *name)
{
	semanage_handle_t *sh = connect_store(0);
	semanage_seuser_key_t *key;
	int exists;

	assert(semanage_seuser_key_create(sh, name, &key) >= 0);
	assert(semanage_seuser_exists(sh, key, &exists) >= 0);
	semanage_seuser_key_free(key);
	disconnect_store(sh);
	return exists;
}

/* Exactly one more record was sent, and it is the given one. */
static void sent(unsigned *seen, int type, const char *name, const char *range,
		 int result)
{
	assert(records == ++*seen);
	assert(last.type == type && last.result == result);
	assert(!strcmp(last.name, name) && !strcmp(last.range, range));
}

int main(void)
{
	char root[] = "/tmp/semanage-seuser-audit-XXXXXX";
	char path[128], data[sizeof(policy)];
	union selinux_callback log = { .func_log = quiet_selinux };
	semanage_handle_t *sh;
	unsigned seen = 0;
	FILE *fp;

	selinux_set_callback(SELINUX_CB_LOG, log);
	cil_set_log_handler(quiet_cil);
	assert(mkdtemp(root));
	snprintf(path, sizeof(path), "%s/etc", root);
	assert(mkdir(path, 0700) == 0);
	snprintf(path, sizeof(path), "%s/etc/selinux", root);
	assert(mkdir(path, 0700) == 0);
	snprintf(path, sizeof(path), "%s/etc/selinux/semanage.conf", root);
	fp = fopen(path, "we");
	assert(fp && fputs(conf, fp) >= 0 && fclose(fp) == 0);
	assert(semanage_set_root(root) == 0);

	sh = connect_store(1);
	memcpy(data, policy, sizeof(policy));
	assert(!semanage_module_install(sh, data, strlen(data), "base", "cil"));
	assert(semanage_commit(sh) >= 0);
	disconnect_store(sh);

	/* A committed mapping: success, but not before the commit. */
	sh = connect_store(1);
	assert(map_login(sh, "alice", "s0") >= 0);
	assert(records == seen);
	assert(semanage_commit(sh) >= 0);
	sent(&seen, AUDIT_ROLE_ASSIGN, "alice", "s0", 1);
	disconnect_store(sh);
	assert(records == seen && mapped("alice"));

	/* A mapping that the commit rejects: failure. */
	sh = connect_store(1);
	assert(map_login(sh, "bob", "s0-s1") >= 0);
	assert(records == seen);
	assert(semanage_commit(sh) < 0);
	sent(&seen, AUDIT_ROLE_ASSIGN, "bob", "s0-s1", 0);
	disconnect_store(sh);
	assert(records == seen && !mapped("bob"));

	/* A mapping that is never committed: nothing to report. */
	sh = connect_store(1);
	assert(map_login(sh, "carol", "s0") >= 0);
	disconnect_store(sh);
	assert(records == seen && !mapped("carol"));

	/* A mapping that cannot enter a transaction: failure, at once. */
	sh = connect_store(0);
	assert(map_login(sh, "dave", "s0") < 0);
	sent(&seen, AUDIT_ROLE_ASSIGN, "dave", "s0", 0);
	disconnect_store(sh);
	assert(records == seen);

	/* A commit that fails leaves nothing of its transaction in the
	 * handle: the next commit on it neither installs the mapping nor
	 * reports it. */
	sh = connect_store(1);
	assert(map_login(sh, "erin", "s0") >= 0);
	memcpy(data, "(invalid", sizeof("(invalid"));
	assert(!semanage_module_install(sh, data, strlen(data), "bad", "cil"));
	assert(semanage_commit(sh) < 0);
	sent(&seen, AUDIT_ROLE_ASSIGN, "erin", "s0", 0);
	assert(semanage_begin_transaction(sh) >= 0);
	assert(semanage_commit(sh) >= 0);
	disconnect_store(sh);
	assert(records == seen && !mapped("erin"));

	/* Removals wait for the commit as well. */
	sh = connect_store(1);
	assert(unmap_login(sh, "alice") >= 0);
	assert(records == seen);
	assert(semanage_commit(sh) >= 0);
	sent(&seen, AUDIT_ROLE_REMOVE, "alice", "", 1);
	disconnect_store(sh);
	assert(records == seen && !mapped("alice"));

	/* A login without a local mapping: nothing is removed. */
	sh = connect_store(1);
	assert(unmap_login(sh, "nobody") >= 0);
	assert(semanage_commit(sh) >= 0);
	disconnect_store(sh);
	assert(records == seen);

	/* Without audit support in the kernel there is nothing to send. */
	audit_errno = EPROTONOSUPPORT;
	sh = connect_store(1);
	assert(map_login(sh, "frank", "s0") >= 0);
	assert(semanage_commit(sh) >= 0);
	disconnect_store(sh);
	assert(records == seen && mapped("frank"));

	assert(audit_fds == 0);
	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("seuser audit records: 8 cases passed\n");
	return 0;
}
