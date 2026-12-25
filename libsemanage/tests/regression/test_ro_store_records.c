/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <ftw.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <semanage/semanage.h>

static const char conf[] = "module-store = direct\n"
			   "ro-store-root = /ro\n"
			   "disable-genhomedircon = true\n"
			   "[sefcontext_compile]\n"
			   "path = /bin/true\n"
			   "args = $@\n"
			   "[end]\n";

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
	"(type staff_t)\n"
	"(role object_r)\n"
	"(role staff_r)\n"
	"(role sysadm_r)\n"
	"(roletype object_r kernel_t)\n"
	"(roletype staff_r staff_t)\n"
	"(roletype sysadm_r staff_t)\n"
	"(allow staff_t kernel_t (file (read)))\n"
	"(user system_u)\n"
	"(userrole system_u object_r)\n"
	"(userlevel system_u (s0))\n"
	"(userrange system_u ((s0) (s0)))\n"
	"(user staff_u)\n"
	"(userrole staff_u staff_r)\n"
	"(userlevel staff_u (s0))\n"
	"(userrange staff_u ((s0) (s0)))\n"
	"(user sysadm_u)\n"
	"(userrole sysadm_u sysadm_r)\n"
	"(userlevel sysadm_u (s0))\n"
	"(userrange sysadm_u ((s0) (s0)))\n";

/* What the generated record files of the store are made from. */
static char records[] =
	"(userprefix staff_u staff)\n"
	"(userprefix sysadm_u sysadm)\n"
	"(selinuxuser root staff_u ((s0) (s0)))\n"
	"(filecon \"/test\" any (system_u object_r kernel_t ((s0) (s0))))\n";

/* A module of the same name without any of that. */
static char no_records[] = "(type local_t)\n";

static const char homedirs[] = "/home/[^/]+/.+\tstaff_u:object_r:staff_t:s0\n";

static char root[] = "/tmp/semanage-ro-store-XXXXXX";

/* Prefix @path with the temporary root of this test. */
static const char *in_root(const char *path)
{
	static char buf[PATH_MAX];

	assert(snprintf(buf, sizeof(buf), "%s%s", root, path) <
	       (int)sizeof(buf));
	return buf;
}

static void write_file(const char *path, const char *text)
{
	FILE *fp = fopen(in_root(path), "w");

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

static semanage_handle_t *connect_store(int in_transaction)
{
	semanage_handle_t *sh = semanage_handle_create();

	assert(sh);
	semanage_msg_set_callback(sh, NULL, NULL);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 0);
	semanage_set_check_contexts(sh, 0);
	semanage_set_store_root(sh, "");
	semanage_select_store(sh, "store", SEMANAGE_CON_DIRECT);
	assert(semanage_connect(sh) >= 0);
	if (in_transaction)
		assert(semanage_begin_transaction(sh) >= 0);
	return sh;
}

static void disconnect_store(semanage_handle_t *sh)
{
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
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

/*
 * Ask a new handle for the records of the policy: the prefix of staff_u,
 * the login mapping of root, the number of file contexts and the number
 * of those for home directories.
 */
static void check(int in_transaction, const char *prefix, int login,
		  unsigned int fcontexts, unsigned int home_fcontexts)
{
	semanage_handle_t *sh = connect_store(in_transaction);
	semanage_fcontext_t **list;
	semanage_user_key_t *user_key;
	semanage_seuser_key_t *login_key;
	semanage_user_t *user;
	unsigned int count, i;
	int exists;

	assert(semanage_user_key_create(sh, "staff_u", &user_key) >= 0);
	assert(semanage_user_query(sh, user_key, &user) >= 0);
	assert(!strcmp(semanage_user_get_prefix(user), prefix));
	semanage_user_free(user);
	semanage_user_key_free(user_key);

	assert(semanage_seuser_key_create(sh, "root", &login_key) >= 0);
	assert(semanage_seuser_exists(sh, login_key, &exists) >= 0);
	assert(exists == login);
	semanage_seuser_key_free(login_key);

	assert(semanage_fcontext_count(sh, &count) >= 0);
	assert(count == fcontexts);

	assert(semanage_fcontext_list_homedirs(sh, &list, &count) >= 0);
	assert(count == home_fcontexts);
	for (i = 0; i < count; i++)
		semanage_fcontext_free(list[i]);
	free(list);

	disconnect_store(sh);
}

/*
 * Give sysadm_u another role the way a client does: look the user up in
 * the transaction, change it and store it as a local record. The record
 * has the prefix that the lookup returned.
 */
static void add_role(void)
{
	semanage_handle_t *sh = connect_store(1);
	semanage_user_key_t *key;
	semanage_user_t *user;

	assert(semanage_user_key_create(sh, "sysadm_u", &key) >= 0);
	assert(semanage_user_query(sh, key, &user) >= 0);
	assert(semanage_user_add_role(sh, user, "staff_r") >= 0);
	assert(semanage_user_modify_local(sh, key, user) >= 0);
	semanage_user_free(user);
	commit(sh);

	sh = connect_store(0);
	assert(semanage_user_query_local(sh, key, &user) >= 0);
	assert(semanage_user_has_role(user, "staff_r"));
	assert(!strcmp(semanage_user_get_prefix(user), "sysadm"));
	semanage_user_free(user);
	semanage_user_key_free(key);
	disconnect_store(sh);
}

int main(void)
{
	semanage_handle_t *sh;
	char path[PATH_MAX];

	assert(mkdtemp(root));
	assert(mkdir(in_root("/etc"), 0700) == 0);
	assert(mkdir(in_root("/etc/selinux"), 0700) == 0);
	assert(mkdir(in_root("/ro"), 0700) == 0);
	write_file("/etc/selinux/semanage.conf", conf);
	assert(semanage_set_root(root) == 0);

	/*
	 * Build the policy in the writable store and make that the read-only
	 * one, so that the policy has no commit in the writable store.
	 * genhomedircon is disabled: its file is written here.
	 */
	sh = connect_store(1);
	install(sh, "base", base);
	install(sh, "records", records);
	commit(sh);
	write_file("/store/active/file_contexts.homedirs", homedirs);
	strcpy(path, in_root("/store"));
	assert(rename(path, in_root("/ro/store")) == 0);

	/* A transaction sees the same records as a lookup outside of one. */
	check(0, "staff", 1, 1, 1);
	check(1, "staff", 1, 1, 1);

	/* So the first local change stores the prefix of the policy. */
	add_role();
	check(0, "staff", 1, 1, 1);
	check(1, "staff", 1, 1, 1);

	/*
	 * A local module replaces the one that the records came from. The
	 * empty files of this commit hide those of the read-only store,
	 * except for the one that only genhomedircon writes.
	 */
	sh = connect_store(1);
	install(sh, "records", no_records);
	commit(sh);
	check(0, "user", 0, 0, 1);
	check(1, "user", 0, 0, 1);

	/*
	 * A commit of an older libsemanage left no file where it had no
	 * records. The policy is still the local one: a transaction does not
	 * take the records of the other policy.
	 */
	assert(unlink(in_root("/store/active/users_extra")) == 0);
	assert(unlink(in_root("/store/active/seusers")) == 0);
	check(1, "user", 0, 0, 1);

	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("Read-only store root records in a transaction: passed.\n");
	return 0;
}
