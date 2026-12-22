/* SPDX-License-Identifier: CC0-1.0 */
/* Use a handle again after a commit on it has failed. */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <ftw.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <semanage/semanage.h>

static char root[] = "/tmp/semanage-failed-commit-XXXXXX";

static const char base[] =
	"(typeattribute cil_gen_require)\n"
	"(roleattribute cil_gen_require)\n"
	"(handleunknown allow)\n"
	"(mls true)\n"
	"(sid security)\n"
	"(sidorder (security))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(type test_t)\n"
	"(type port_t)\n"
	"(role object_r)\n"
	"(role test_r)\n"
	"(roletype object_r test_t)\n"
	"(roletype object_r port_t)\n"
	"(roletype test_r test_t)\n"
	"(user system_u)\n"
	"(userrole system_u object_r)\n"
	"(userrole system_u test_r)\n"
	"(userlevel system_u (s0))\n"
	"(userrange system_u ((s0) (s0)))\n"
	"(sidcontext security (system_u object_r test_t ((s0) (s0))))\n"
	"(class test_class (test_perm))\n"
	"(classorder (test_class))\n"
	"(boolean test_bool false)\n"
	"(allow test_t self (test_class (test_perm)))\n";

/* A module that does not compile: the commit fails before the merge. */
static const char broken[] =
	"(allow missing_t self (test_class (test_perm)))\n";

#define PORT_CON "system_u:object_r:port_t:s0"
#define FILE_CON "system_u:object_r:test_t:s0"

/* How the commit of the first transaction fails. */
enum failure {
	BROKEN_MODULE, /* a module does not compile */
	BAD_RECORD, /* a port with a type that the policy does not have */
	AFTER_FLUSH, /* the records are written, the file contexts fail */
};

static const char *const names[] = {
	"a module that does not compile",
	"a record that the policy rejects",
	"a failure after the records are written",
};

static int failures;

static void check(int ok, const char *when, const char *what)
{
	if (ok)
		return;
	printf("  %s: %s\n", when, what);
	failures++;
}

static void make_dir(const char *dir)
{
	char path[PATH_MAX];

	snprintf(path, sizeof(path), "%s%s", root, dir);
	assert(mkdir(path, 0700) == 0);
}

static void write_file(const char *file, const char *text)
{
	char path[PATH_MAX];
	FILE *fp;

	snprintf(path, sizeof(path), "%s%s", root, file);
	fp = fopen(path, "w");
	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

/* The program that the commit runs on the file contexts. */
static void set_compiler(const char *program)
{
	char path[PATH_MAX];

	snprintf(path, sizeof(path), "%s/compile", root);
	assert(unlink(path) == 0 || access(path, F_OK) != 0);
	assert(symlink(program, path) == 0);
}

static int remove_entry(const char *path,
			__attribute__((unused)) const struct stat *sb,
			__attribute__((unused)) int type,
			__attribute__((unused)) struct FTW *ftw)
{
	return remove(path);
}

static semanage_handle_t *connect_store(void)
{
	semanage_handle_t *sh = semanage_handle_create();

	assert(sh);
	/* The commits that fail report it; the test says what it finds. */
	semanage_msg_set_callback(sh, NULL, NULL);
	semanage_set_store_root(sh, "");
	semanage_select_store(sh, "store", SEMANAGE_CON_DIRECT);
	semanage_set_reload(sh, 0);
	semanage_set_check_contexts(sh, 0);
	assert(semanage_connect(sh) >= 0);
	return sh;
}

static void end(semanage_handle_t *sh)
{
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
}

static void set_port(semanage_handle_t *sh, int number, const char *context)
{
	semanage_port_key_t *key;
	semanage_port_t *port;
	semanage_context_t *con;

	assert(semanage_port_key_create(sh, number, number, SEMANAGE_PROTO_TCP,
					&key) >= 0);
	assert(semanage_port_create(sh, &port) >= 0);
	semanage_port_set_port(port, number);
	semanage_port_set_proto(port, SEMANAGE_PROTO_TCP);
	assert(semanage_context_from_string(sh, context, &con) >= 0);
	assert(semanage_port_set_con(sh, port, con) >= 0);
	assert(semanage_port_modify_local(sh, key, port) >= 0);
	semanage_context_free(con);
	semanage_port_free(port);
	semanage_port_key_free(key);
}

static void del_port(semanage_handle_t *sh, int number)
{
	semanage_port_key_t *key;

	assert(semanage_port_key_create(sh, number, number, SEMANAGE_PROTO_TCP,
					&key) >= 0);
	assert(semanage_port_del_local(sh, key) >= 0);
	semanage_port_key_free(key);
}

/* Whether a port has a local record (bit 0) and is in the policy (bit 1). */
static int has_port(semanage_handle_t *sh, int number)
{
	semanage_port_key_t *key;
	int local = -1, policy = -1;

	assert(semanage_port_key_create(sh, number, number, SEMANAGE_PROTO_TCP,
					&key) >= 0);
	assert(semanage_port_exists_local(sh, key, &local) >= 0);
	assert(semanage_port_exists(sh, key, &policy) >= 0);
	semanage_port_key_free(key);
	return (local ? 1 : 0) | (policy ? 2 : 0);
}

static void set_bool(semanage_handle_t *sh, const char *name, int value)
{
	semanage_bool_key_t *key;
	semanage_bool_t *boolean;

	assert(semanage_bool_key_create(sh, name, &key) >= 0);
	assert(semanage_bool_create(sh, &boolean) >= 0);
	assert(semanage_bool_set_name(sh, boolean, name) >= 0);
	semanage_bool_set_value(boolean, value);
	assert(semanage_bool_modify_local(sh, key, boolean) >= 0);
	semanage_bool_free(boolean);
	semanage_bool_key_free(key);
}

static int has_bool(semanage_handle_t *sh, const char *name)
{
	semanage_bool_key_t *key;
	int local = -1;

	assert(semanage_bool_key_create(sh, name, &key) >= 0);
	assert(semanage_bool_exists_local(sh, key, &local) >= 0);
	semanage_bool_key_free(key);
	return local;
}

static void set_login(semanage_handle_t *sh, const char *name)
{
	semanage_seuser_key_t *key;
	semanage_seuser_t *seuser;

	assert(semanage_seuser_key_create(sh, name, &key) >= 0);
	assert(semanage_seuser_create(sh, &seuser) >= 0);
	assert(semanage_seuser_set_name(sh, seuser, name) >= 0);
	assert(semanage_seuser_set_sename(sh, seuser, "system_u") >= 0);
	assert(semanage_seuser_set_mlsrange(sh, seuser, "s0") >= 0);
	assert(semanage_seuser_modify_local(sh, key, seuser) >= 0);
	semanage_seuser_free(seuser);
	semanage_seuser_key_free(key);
}

static int has_login(semanage_handle_t *sh, const char *name)
{
	semanage_seuser_key_t *key;
	int local = -1, policy = -1;

	assert(semanage_seuser_key_create(sh, name, &key) >= 0);
	assert(semanage_seuser_exists_local(sh, key, &local) >= 0);
	assert(semanage_seuser_exists(sh, key, &policy) >= 0);
	semanage_seuser_key_free(key);
	return (local ? 1 : 0) | (policy ? 2 : 0);
}

static void set_user(semanage_handle_t *sh, const char *name)
{
	semanage_user_key_t *key;
	semanage_user_t *user;

	assert(semanage_user_key_create(sh, name, &key) >= 0);
	assert(semanage_user_create(sh, &user) >= 0);
	assert(semanage_user_set_name(sh, user, name) >= 0);
	assert(semanage_user_set_prefix(sh, user, "user") >= 0);
	assert(semanage_user_set_mlslevel(sh, user, "s0") >= 0);
	assert(semanage_user_set_mlsrange(sh, user, "s0") >= 0);
	assert(semanage_user_add_role(sh, user, "test_r") >= 0);
	assert(semanage_user_modify_local(sh, key, user) >= 0);
	semanage_user_free(user);
	semanage_user_key_free(key);
}

static int has_user(semanage_handle_t *sh, const char *name)
{
	semanage_user_key_t *key;
	int local = -1, policy = -1;

	assert(semanage_user_key_create(sh, name, &key) >= 0);
	assert(semanage_user_exists_local(sh, key, &local) >= 0);
	assert(semanage_user_exists(sh, key, &policy) >= 0);
	semanage_user_key_free(key);
	return (local ? 1 : 0) | (policy ? 2 : 0);
}

static void set_fcontext(semanage_handle_t *sh, const char *expr)
{
	semanage_fcontext_key_t *key;
	semanage_fcontext_t *fcontext;
	semanage_context_t *con;

	assert(semanage_fcontext_key_create(sh, expr, SEMANAGE_FCONTEXT_ALL,
					    &key) >= 0);
	assert(semanage_fcontext_create(sh, &fcontext) >= 0);
	assert(semanage_fcontext_set_expr(sh, fcontext, expr) >= 0);
	semanage_fcontext_set_type(fcontext, SEMANAGE_FCONTEXT_ALL);
	assert(semanage_context_from_string(sh, FILE_CON, &con) >= 0);
	assert(semanage_fcontext_set_con(sh, fcontext, con) >= 0);
	assert(semanage_fcontext_modify_local(sh, key, fcontext) >= 0);
	semanage_context_free(con);
	semanage_fcontext_free(fcontext);
	semanage_fcontext_key_free(key);
}

static int has_fcontext(semanage_handle_t *sh, const char *expr)
{
	semanage_fcontext_key_t *key;
	int local = -1;

	assert(semanage_fcontext_key_create(sh, expr, SEMANAGE_FCONTEXT_ALL,
					    &key) >= 0);
	assert(semanage_fcontext_exists_local(sh, key, &local) >= 0);
	semanage_fcontext_key_free(key);
	return local;
}

/* The line of a login in the installed seusers file. */
static int installed_login(const char *name)
{
	char path[PATH_MAX], line[256];
	size_t len = strlen(name);
	int found = 0;
	FILE *fp;

	snprintf(path, sizeof(path), "%s/etc/selinux/store/seusers", root);
	fp = fopen(path, "r");
	assert(fp);
	while (fgets(line, sizeof(line), fp))
		if (!strncmp(line, name, len) && line[len] == ':')
			found = 1;
	fclose(fp);
	return found;
}

/*
 * Nothing of the failed transaction is there: its additions are neither
 * local records nor in the policy, and the local port that it deleted is
 * both.
 */
static void check_unchanged(semanage_handle_t *sh, const char *when)
{
	check(has_port(sh, 8080) == 0, when, "the added port is there");
	check(has_port(sh, 8081) == 3, when, "the deleted port is gone");
	check(has_bool(sh, "test_bool") == 0, when, "the boolean is set");
	check(has_login(sh, "failed") == 0, when, "the added login is there");
	check(has_user(sh, "failed_u") == 0, when, "the added user is there");
	check(has_fcontext(sh, "/failed") == 0, when,
	      "the added file context is there");
}

static void test_failed_commit(enum failure how)
{
	semanage_handle_t *sh = connect_store();
	semanage_handle_t *other;

	/* Read each kind of record before the transaction. */
	check_unchanged(sh, "before the transaction");

	assert(semanage_begin_transaction(sh) >= 0);
	set_port(sh, 8080, PORT_CON);
	del_port(sh, 8081);
	set_bool(sh, "test_bool", 1);
	set_login(sh, "failed");
	set_user(sh, "failed_u");
	set_fcontext(sh, "/failed");
	if (how == BROKEN_MODULE)
		assert(semanage_module_install(sh, (char *)broken,
					       sizeof(broken) - 1, "broken",
					       "cil") >= 0);
	if (how == BAD_RECORD)
		set_port(sh, 8082, "system_u:object_r:missing_t:s0");
	if (how == AFTER_FLUSH)
		set_compiler("/bin/false");
	assert(semanage_commit(sh) < 0);
	set_compiler("/bin/true");

	check_unchanged(sh, "after the failed commit");

	/* Another handle sees the store. */
	other = connect_store();
	check_unchanged(other, "on another handle");
	end(other);

	/* The next transaction on the handle only adds another port. */
	assert(semanage_begin_transaction(sh) >= 0);
	check_unchanged(sh, "in the next transaction");
	set_port(sh, 9090, PORT_CON);
	check(semanage_commit(sh) >= 0, "the next transaction",
	      "its commit fails");
	check(has_port(sh, 9090) == 3, "after the next commit",
	      "its port is not there");
	check_unchanged(sh, "after the next commit");
	end(sh);

	other = connect_store();
	check(has_port(other, 9090) == 3, "on a new handle",
	      "the port of the next transaction is not there");
	check_unchanged(other, "on a new handle");
	check(!installed_login("failed"), "on a new handle",
	      "the added login is in the installed seusers");
	end(other);
}

/* A store with one local port, in a directory of its own. */
static void make_store(void)
{
	semanage_handle_t *sh;
	char conf[PATH_MAX + 128];

	assert(mkdtemp(root));
	make_dir("/etc");
	make_dir("/etc/selinux");
	snprintf(conf, sizeof(conf),
		 "usepasswd = false\n[sefcontext_compile]\n"
		 "path = %s/compile\nargs = $@\n[end]\n",
		 root);
	write_file("/etc/selinux/semanage.conf", conf);
	set_compiler("/bin/true");
	make_dir("/store");
	make_dir("/store/active");
	make_dir("/store/active/modules");
	make_dir("/store/active/modules/100");
	make_dir("/store/active/modules/100/base");
	write_file("/store/active/modules/100/base/cil", base);
	write_file("/store/active/modules/100/base/lang_ext", "cil");
	assert(semanage_set_root(root) == 0);

	sh = connect_store();
	assert(semanage_begin_transaction(sh) >= 0);
	semanage_set_rebuild(sh, 1);
	set_port(sh, 8081, PORT_CON);
	assert(semanage_commit(sh) >= 0);
	end(sh);
}

int main(void)
{
	unsigned int i;
	int status, failed = 0;
	pid_t pid;

	setvbuf(stdout, NULL, _IOLBF, 0);
	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		/* Each case in a process and in a store of its own. */
		fflush(stdout);
		pid = fork();
		assert(pid >= 0);
		if (!pid) {
			printf("Failed commit, %s:\n", names[i]);
			make_store();
			test_failed_commit(i);
			assert(nftw(root, remove_entry, 16,
				    FTW_DEPTH | FTW_PHYS) == 0);
			fflush(stdout);
			_exit(failures ? 1 : 0);
		}
		assert(waitpid(pid, &status, 0) == pid);
		if (!WIFEXITED(status) || WEXITSTATUS(status))
			failed = 1;
	}

	if (failed) {
		printf("Failed commit: FAILED.\n");
		return 1;
	}
	printf("Failed commit: passed.\n");
	return 0;
}
