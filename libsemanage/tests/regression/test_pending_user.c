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

static int remove_entry(const char *path,
			__attribute__((unused)) const struct stat *sb,
			__attribute__((unused)) int type,
			__attribute__((unused)) struct FTW *ftw)
{
	return remove(path);
}

static semanage_handle_t *begin(void)
{
	semanage_handle_t *sh = semanage_handle_create();

	assert(sh);
	semanage_set_store_root(sh, "");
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

	/* A range that the modified user no longer allows. Only a rebuild
	 * validates mappings that did not change. */
	sh = begin();
	semanage_set_rebuild(sh, 1);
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

int main(void)
{
	semanage_handle_t *sh;

	assert(mkdtemp(root));
	make_dir("/etc");
	make_dir("/etc/selinux");
	write_file("/etc/selinux/semanage.conf", "usepasswd = false\n"
						 "[sefcontext_compile]\n"
						 "path = /bin/true\n"
						 "args = $@\n"
						 "[end]\n");
	make_dir("/store");
	make_dir("/store/active");
	make_dir("/store/active/modules");
	make_dir("/store/active/modules/100");
	make_dir("/store/active/modules/100/base");
	write_file("/store/active/modules/100/base/cil", base);
	write_file("/store/active/modules/100/base/lang_ext", "cil");
	assert(semanage_set_root(root) == 0);

	sh = begin();
	semanage_set_rebuild(sh, 1);
	assert(semanage_commit(sh) >= 0);
	end(sh);

	test_commit();
	test_homedir_contexts();
	test_failed_commit();

	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("Pending users: passed.\n");
	return 0;
}
