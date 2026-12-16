/* SPDX-License-Identifier: CC0-1.0 */
/* Add or modify an SELinux user and use it in the same transaction. */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <ftw.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <semanage/semanage.h>

static char root[] = "/tmp/semanage-pending-user-XXXXXX";

static const char base[] =
	"(typeattribute cil_gen_require)\n"
	"(roleattribute cil_gen_require)\n"
	"(handleunknown allow)\n"
	"(mls true)\n"
	"(sid security)\n"
	"(sidorder (security))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(category c0)\n"
	"(categoryorder (c0))\n"
	"(sensitivitycategory s0 (c0))\n"
	"(type test_t)\n"
	"(role object_r)\n"
	"(role test_r)\n"
	"(roletype object_r test_t)\n"
	"(roletype test_r test_t)\n"
	"(user system_u)\n"
	"(userrole system_u object_r)\n"
	"(userrole system_u test_r)\n"
	"(userlevel system_u (s0))\n"
	"(userrange system_u ((s0) (s0)))\n"
	"(user wide_u)\n"
	"(userrole wide_u test_r)\n"
	"(userlevel wide_u (s0))\n"
	"(userrange wide_u ((s0) (s0 (c0))))\n"
	"(sidcontext security (system_u object_r test_t ((s0) (s0))))\n"
	"(class test_class (test_perm))\n"
	"(classorder (test_class))\n"
	"(allow test_t self (test_class (test_perm)))\n"
	"(filecon \"HOME_DIR/ROLE\" any (system_u object_r test_t ((s0) (s0))))\n"
	"(filecon \"/run/%{USERNAME}\" any"
	" (system_u object_r test_t ((s0) (s0))))\n";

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

static void write_conf(const char *ro_roots)
{
	char conf[PATH_MAX];

	snprintf(conf, sizeof(conf),
		 "usepasswd = false\n%s[sefcontext_compile]\n"
		 "path = /bin/true\nargs = $@\n[end]\n",
		 ro_roots);
	write_file("/etc/selinux/semanage.conf", conf);
}

static int remove_entry(const char *path,
			__attribute__((unused)) const struct stat *sb,
			__attribute__((unused)) int type,
			__attribute__((unused)) struct FTW *ftw)
{
	return remove(path);
}

static const char *store_root = "";

static semanage_handle_t *begin(void)
{
	semanage_handle_t *sh = semanage_handle_create();

	assert(sh);
	semanage_set_store_root(sh, store_root);
	semanage_select_store(sh, "store", SEMANAGE_CON_DIRECT);
	semanage_set_reload(sh, 0);
	semanage_set_check_contexts(sh, 0);
	assert(semanage_connect(sh) >= 0);
	assert(semanage_begin_transaction(sh) >= 0);
	return sh;
}

static void end(semanage_handle_t *sh)
{
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
}

/* Add or replace a user, checking first whether it exists, as semanage does. */
static void set_user(semanage_handle_t *sh, const char *name, const char *range,
		     int expect_exists)
{
	semanage_user_key_t *key;
	semanage_user_t *user;
	int exists = -1;

	assert(semanage_user_key_create(sh, name, &key) >= 0);
	assert(semanage_user_exists(sh, key, &exists) >= 0);
	assert(exists == expect_exists);
	assert(semanage_user_create(sh, &user) >= 0);
	assert(semanage_user_set_name(sh, user, name) >= 0);
	assert(semanage_user_set_prefix(sh, user, "user") >= 0);
	assert(semanage_user_set_mlslevel(sh, user, "s0") >= 0);
	assert(semanage_user_set_mlsrange(sh, user, range) >= 0);
	assert(semanage_user_add_role(sh, user, "test_r") >= 0);
	assert(semanage_user_modify_local(sh, key, user) >= 0);
	semanage_user_free(user);
	semanage_user_key_free(key);
}

/* Delete the local record of a user. */
static void del_user(semanage_handle_t *sh, const char *name)
{
	semanage_user_key_t *key;

	assert(semanage_user_key_create(sh, name, &key) >= 0);
	assert(semanage_user_del_local(sh, key) >= 0);
	semanage_user_key_free(key);
}

static int set_login(semanage_handle_t *sh, const char *name, const char *user,
		     const char *range)
{
	semanage_seuser_key_t *key;
	semanage_seuser_t *seuser;
	int rc;

	assert(semanage_seuser_key_create(sh, name, &key) >= 0);
	assert(semanage_seuser_create(sh, &seuser) >= 0);
	assert(semanage_seuser_set_name(sh, seuser, name) >= 0);
	assert(semanage_seuser_set_sename(sh, seuser, user) >= 0);
	if (range)
		assert(semanage_seuser_set_mlsrange(sh, seuser, range) >= 0);
	rc = semanage_seuser_modify_local(sh, key, seuser);
	semanage_seuser_free(seuser);
	semanage_seuser_key_free(key);
	return rc;
}

/* Check a login mapping with a new handle. */
static void check_login(const char *name, const char *user, const char *range)
{
	semanage_handle_t *sh = begin();
	semanage_seuser_key_t *key;
	semanage_seuser_t *seuser;
	int exists = -1;

	assert(semanage_seuser_key_create(sh, name, &key) >= 0);
	assert(semanage_seuser_exists(sh, key, &exists) >= 0);
	assert(exists == (user != NULL));
	if (user) {
		assert(semanage_seuser_query(sh, key, &seuser) >= 0);
		assert(!strcmp(semanage_seuser_get_sename(seuser), user));
		assert(!strcmp(semanage_seuser_get_mlsrange(seuser), range));
		semanage_seuser_free(seuser);
	}
	semanage_seuser_key_free(key);
	end(sh);
}

static void test_commit(void)
{
	semanage_handle_t *sh;

	/* The user first */
	sh = begin();
	set_user(sh, "first_u", "s0", 0);
	assert(set_login(sh, "first", "first_u", "s0") >= 0);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	check_login("first", "first_u", "s0");

	/* The login mapping first, as in the output of semanage export */
	sh = begin();
	assert(set_login(sh, "second", "second_u", "s0") >= 0);
	set_user(sh, "second_u", "s0", 0);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	check_login("second", "second_u", "s0");

	/* A range that only the modified user allows */
	sh = begin();
	set_user(sh, "first_u", "s0-s0:c0", 1);
	assert(set_login(sh, "third", "first_u", "s0-s0:c0") >= 0);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	check_login("third", "first_u", "s0-s0:c0");

	/* A range that the modified user no longer allows */
	sh = begin();
	set_user(sh, "first_u", "s0", 1);
	assert(semanage_commit(sh) < 0);
	end(sh);

	/* A user that is never defined */
	sh = begin();
	assert(set_login(sh, "fourth", "missing_u", "s0") >= 0);
	assert(semanage_commit(sh) < 0);
	end(sh);
	check_login("fourth", NULL, NULL);
}

/* Without a range, the mapping gets that of the user. */
static void test_default_range(void)
{
	semanage_handle_t *sh;
	char path[PATH_MAX];

	/* A user added in the transaction */
	sh = begin();
	set_user(sh, "fifth_u", "s0-s0:c0", 0);
	assert(set_login(sh, "fifth", "fifth_u", NULL) >= 0);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	check_login("fifth", "fifth_u", "s0-s0:c0");

	/* A user modified in the transaction */
	sh = begin();
	set_user(sh, "fifth_u", "s0", 1);
	assert(set_login(sh, "fifth", "fifth_u", NULL) >= 0);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	check_login("fifth", "fifth_u", "s0");

	/* A policy user whose wider override is deleted in the transaction */
	sh = begin();
	set_user(sh, "system_u", "s0-s0:c0", 1);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	sh = begin();
	del_user(sh, "system_u");
	assert(set_login(sh, "tenth", "system_u", NULL) >= 0);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	check_login("tenth", "system_u", "s0");

	/* The same with a narrower override */
	sh = begin();
	set_user(sh, "wide_u", "s0", 1);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	sh = begin();
	del_user(sh, "wide_u");
	assert(set_login(sh, "eighth", "wide_u", NULL) >= 0);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	check_login("eighth", "wide_u", "s0-s0:c0");

	/* A user with no local record */
	sh = begin();
	assert(set_login(sh, "sixth", "system_u", NULL) >= 0);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	check_login("sixth", "system_u", "s0");

	/* A user that does not exist */
	sh = begin();
	assert(set_login(sh, "seventh", "missing_u", NULL) < 0);
	end(sh);

	/* A user that only had a local record, deleted in the transaction */
	sh = begin();
	set_user(sh, "local_u", "s0", 0);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	sh = begin();
	del_user(sh, "local_u");
	assert(set_login(sh, "ninth", "local_u", NULL) < 0);
	end(sh);

	/* A policy user, when local users changed but there is no linked policy */
	snprintf(path, sizeof(path), "%s/store/active/policy.linked", root);
	assert(remove(path) == 0);
	sh = begin();
	del_user(sh, "local_u");
	assert(set_login(sh, "eleventh", "system_u", NULL) >= 0);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	check_login("eleventh", "system_u", "s0");
}

/* Does a path with this last component have a home directory context? */
static bool has_homedir_context(const char *last)
{
	char path[PATH_MAX], line[1024], want[64];
	bool found = false;
	FILE *fp;

	snprintf(path, sizeof(path),
		 "%s/etc/selinux/store/contexts/files/file_contexts.homedirs",
		 root);
	snprintf(want, sizeof(want), "/%s\t", last);
	fp = fopen(path, "r");
	assert(fp);
	while (fgets(line, sizeof(line), fp)) {
		if (strstr(line, want))
			found = true;
	}
	assert(fclose(fp) == 0);
	return found;
}

/* genhomedircon uses the new prefix of a modified user. */
static void test_homedir_contexts(void)
{
	static const char *const prefixes[] = { "one", "two" };
	semanage_handle_t *sh;
	semanage_user_key_t *key;
	semanage_user_t *user;

	/* genhomedircon skips logins that have no account, so use root */
	sh = begin();
	set_user(sh, "home_u", "s0", 0);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	sh = begin();
	assert(set_login(sh, "root", "home_u", "s0") >= 0);
	assert(semanage_commit(sh) >= 0);
	end(sh);

	for (int i = 0; i < 2; i++) {
		sh = begin();
		assert(semanage_user_key_create(sh, "home_u", &key) >= 0);
		assert(semanage_user_query(sh, key, &user) >= 0);
		assert(semanage_user_set_prefix(sh, user, prefixes[i]) >= 0);
		assert(semanage_user_modify_local(sh, key, user) >= 0);
		semanage_user_free(user);
		semanage_user_key_free(key);
		assert(semanage_commit(sh) >= 0);
		end(sh);
		assert(has_homedir_context(prefixes[i]));
		assert(!has_homedir_context(prefixes[!i]));
	}
}

/* After a failed commit, the next transaction sees the old policy. */
static void test_failed_commit(void)
{
	semanage_handle_t *sh = begin();
	semanage_user_key_t *key;
	int exists = -1;

	set_user(sh, "failed_u", "s0", 0);
	assert(set_login(sh, "failed", "missing_u", "s0") >= 0);
	assert(semanage_commit(sh) < 0);
	assert(semanage_begin_transaction(sh) >= 0);
	assert(semanage_user_key_create(sh, "failed_u", &key) >= 0);
	assert(semanage_user_exists(sh, key, &exists) >= 0);
	assert(exists == 0);
	semanage_user_key_free(key);
	end(sh);
}

/* Run something in a child, and wait for it in the parent. The library only
 * sets the paths of the store once in a process. */
static bool in_child(void)
{
	int status;
	pid_t pid = fork();

	assert(pid >= 0);
	if (pid == 0)
		return true;
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	return false;
}

/* Build a read-only store in which vendor_u has this range. */
static void make_vendor_store(const char *name, const char *high)
{
	semanage_handle_t *sh;
	char path[PATH_MAX], cil[sizeof(base) + 256];
	size_t i;
	static const char *const dirs[] = { "",
					    "/store",
					    "/store/active",
					    "/store/active/modules",
					    "/store/active/modules/100",
					    "/store/active/modules/100/base" };

	for (i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
		snprintf(path, sizeof(path), "%s%s", name, dirs[i]);
		make_dir(path);
	}
	snprintf(cil, sizeof(cil),
		 "%s(user vendor_u)\n(userrole vendor_u test_r)\n"
		 "(userlevel vendor_u (s0))\n"
		 "(userrange vendor_u ((s0) %s))\n",
		 base, high);
	snprintf(path, sizeof(path), "%s/store/active/modules/100/base/cil",
		 name);
	write_file(path, cil);
	snprintf(path, sizeof(path),
		 "%s/store/active/modules/100/base/lang_ext", name);
	write_file(path, "cil");

	store_root = name;
	sh = begin();
	semanage_set_rebuild(sh, 1);
	assert(semanage_commit(sh) >= 0);
	end(sh);
}

static void build_vendor_store(const char *name, const char *high)
{
	if (in_child()) {
		make_vendor_store(name, high);
		_exit(0);
	}
}

static void store_path(char path[PATH_MAX], const char *name, const char *file)
{
	int len = snprintf(path, PATH_MAX, "%s%s/store/active/%s", root, name,
			   file);

	assert(len > 0 && len < PATH_MAX);
}

/* Add a mapping to vendor_u in the transaction that deletes its override. */
static int login_without_override(semanage_handle_t **sh, const char *name)
{
	*sh = begin();
	del_user(*sh, "vendor_u");
	return set_login(*sh, name, "vendor_u", NULL);
}

/* A store with a kernel policy of its own, but no linked policy, does not use
 * the linked policy of a read-only store. */
static void test_own_kernel_policy(const char *wstore, const char *vendor,
				   const char *range)
{
	semanage_handle_t *sh;
	char path[PATH_MAX], conf[128];

	snprintf(conf, sizeof(conf), "ro-store-root = %s\n", vendor);
	write_conf(conf);
	store_root = wstore;
	store_path(path, wstore, "policy.linked");
	assert(remove(path) == 0);

	sh = begin();
	set_user(sh, "other_u", "s0", 0);
	assert(set_login(sh, "own", "vendor_u", NULL) >= 0);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	check_login("own", "vendor_u", range);
}

/* Leave only the local records in a store. */
static void remove_policies(const char *name)
{
	char path[PATH_MAX];

	store_path(path, name, "policy.linked");
	assert(remove(path) == 0);
	store_path(path, name, "policy.kern");
	assert(remove(path) == 0);
}

/* If the writable store has no policy, the linked policy comes from the first
 * read-only store with a policy. One that cannot be read is an error, not a
 * reason to use the next store. */
static void test_vendor_range(const char *high, const char *low,
			      const char *range, const char *low_range,
			      const char *wstore)
{
	const char *override = low_range;
	semanage_handle_t *sh;
	semanage_seuser_key_t *key;
	semanage_seuser_t *seuser;
	char linked[PATH_MAX], moved[PATH_MAX], locked[PATH_MAX];
	char high_kern[PATH_MAX], low_kern[PATH_MAX], conf[128];

	make_dir(wstore);
	store_root = wstore;
	snprintf(conf, sizeof(conf), "ro-store-root = %s:%s\n", high, low);
	write_conf(conf);

	sh = begin();
	set_user(sh, "vendor_u", override, 1);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	remove_policies(wstore);

	store_path(linked, high, "policy.linked");
	snprintf(locked, sizeof(locked), "%s%s/locked", root, high);
	snprintf(moved, sizeof(moved), "%s%s/locked/policy.linked", root, high);
	assert(mkdir(locked, 0700) == 0);
	assert(rename(linked, moved) == 0);

	/* A symbolic link that leads nowhere else */
	assert(symlink("policy.linked", linked) == 0);
	assert(login_without_override(&sh, "vendor") < 0);
	end(sh);
	assert(remove(linked) == 0);

	/* A directory that cannot be searched, except by root */
	assert(symlink(moved, linked) == 0);
	if (geteuid() != 0) {
		assert(chmod(locked, 0) == 0);
		assert(login_without_override(&sh, "vendor") < 0);
		end(sh);
		assert(chmod(locked, 0700) == 0);
	}

	assert(login_without_override(&sh, "vendor") >= 0);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	check_login("vendor", "vendor_u", range);

	sh = begin();
	assert(semanage_seuser_key_create(sh, "vendor", &key) >= 0);
	assert(semanage_seuser_del_local(sh, key) >= 0);
	set_user(sh, "vendor_u", override, 1);
	assert(semanage_commit(sh) >= 0);
	end(sh);
	remove_policies(wstore);

	/* Without any policy in the first store, the next store is used. Give
	 * that the kernel policy of the first one, to tell its policies apart.
	 */
	assert(remove(linked) == 0);
	store_path(high_kern, high, "policy.kern");
	store_path(low_kern, low, "policy.kern");
	assert(rename(high_kern, low_kern) == 0);
	assert(login_without_override(&sh, "vendor") >= 0);
	assert(semanage_seuser_query_local(sh, key, &seuser) >= 0);
	assert(!strcmp(semanage_seuser_get_mlsrange(seuser), low_range));
	semanage_seuser_free(seuser);
	semanage_seuser_key_free(key);
	end(sh);
}

int main(void)
{
	semanage_handle_t *sh;

	assert(mkdtemp(root));
	make_dir("/etc");
	make_dir("/etc/selinux");
	write_conf("");
	make_dir("/store");
	make_dir("/store/active");
	make_dir("/store/active/modules");
	make_dir("/store/active/modules/100");
	make_dir("/store/active/modules/100/base");
	write_file("/store/active/modules/100/base/cil", base);
	write_file("/store/active/modules/100/base/lang_ext", "cil");
	assert(semanage_set_root(root) == 0);

	/* Each test changes the read-only stores, so it gets its own. */
	build_vendor_store("/narrow1", "(s0)");
	build_vendor_store("/wide1", "(s0 (c0))");
	build_vendor_store("/narrow2", "(s0)");
	build_vendor_store("/wide2", "(s0 (c0))");
	build_vendor_store("/own1", "(s0)");
	build_vendor_store("/own2", "(s0 (c0))");
	if (in_child()) {
		test_own_kernel_policy("/own1", "/wide1", "s0");
		_exit(0);
	}
	if (in_child()) {
		test_own_kernel_policy("/own2", "/narrow1", "s0-s0:c0");
		_exit(0);
	}
	if (in_child()) {
		test_vendor_range("/narrow1", "/wide1", "s0", "s0-s0:c0",
				  "/w1");
		_exit(0);
	}
	if (in_child()) {
		test_vendor_range("/wide2", "/narrow2", "s0-s0:c0", "s0",
				  "/w2");
		_exit(0);
	}
	write_conf("");

	sh = begin();
	semanage_set_rebuild(sh, 1);
	assert(semanage_commit(sh) >= 0);
	end(sh);

	test_commit();
	test_default_range();
	test_homedir_contexts();
	test_failed_commit();

	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("Pending users: passed.\n");
	return 0;
}
