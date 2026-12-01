/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <semanage/semanage.h>

static char root[] = "/tmp/semanage-ro-store-XXXXXX";

static void make_dir(const char *dir)
{
	char path[256];

	snprintf(path, sizeof(path), "%s%s", root, dir);
	assert(mkdir(path, 0700) == 0 || errno == EEXIST);
}

static void write_file(const char *file, const char *data, size_t len)
{
	char path[256];
	FILE *fp;

	snprintf(path, sizeof(path), "%s%s", root, file);
	fp = fopen(path, "w");
	assert(fp);
	assert(fwrite(data, 1, len, fp) == len);
	assert(fclose(fp) == 0);
}

static void install_policy(const char *policy, const char *file)
{
	static char data[65536];
	FILE *fp = fopen(policy, "r");
	size_t len;

	assert(fp);
	len = fread(data, 1, sizeof(data), fp);
	assert(len > 0 && len < sizeof(data));
	assert(fclose(fp) == 0);
	write_file(file, data, len);
}

static int remove_entry(const char *path, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

/* Ask a new handle for a boolean and a port of the policy. */
static void check(int in_transaction, int expect_bool, int expect_port)
{
	semanage_handle_t *sh = semanage_handle_create();
	semanage_bool_key_t *bool_key;
	semanage_port_key_t *port_key;
	int bool_exists = -1, port_exists = -1;

	assert(sh);
	semanage_select_store(sh, "store", SEMANAGE_CON_DIRECT);
	assert(semanage_connect(sh) >= 0);
	if (in_transaction)
		assert(semanage_begin_transaction(sh) >= 0);

	assert(semanage_bool_key_create(sh, "first_bool", &bool_key) >= 0);
	assert(semanage_port_key_create(sh, 80, 80, SEMANAGE_PROTO_TCP,
					&port_key) >= 0);
	assert(semanage_bool_exists(sh, bool_key, &bool_exists) >= 0);
	assert(semanage_port_exists(sh, port_key, &port_exists) >= 0);
	assert(bool_exists == expect_bool);
	assert(port_exists == expect_port);

	semanage_bool_key_free(bool_key);
	semanage_port_key_free(port_key);
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
}

static void check_error_retry(int in_transaction, int denied)
{
	char policy[256];
	semanage_handle_t *sh = semanage_handle_create();
	semanage_bool_key_t *key;
	int exists = -1;

	snprintf(policy, sizeof(policy), "%s/high/store/active/policy.kern",
		 root);
	if (denied) {
		install_policy("test_bool.policy",
			       "/high/store/active/policy.kern");
		assert(chmod(policy, 0) == 0);
	} else {
		assert(symlink("policy.kern", policy) == 0);
	}

	assert(sh);
	semanage_select_store(sh, "store", SEMANAGE_CON_DIRECT);
	assert(semanage_connect(sh) >= 0);
	if (in_transaction)
		assert(semanage_begin_transaction(sh) >= 0);
	assert(semanage_bool_key_create(sh, "first_bool", &key) >= 0);
	assert(semanage_bool_exists(sh, key, &exists) < 0);

	if (denied) {
		assert(chmod(policy, 0600) == 0);
	} else {
		assert(unlink(policy) == 0);
		install_policy("test_bool.policy",
			       "/high/store/active/policy.kern");
	}
	assert(semanage_bool_exists(sh, key, &exists) >= 0);
	assert(exists == 1);
	semanage_bool_key_free(key);
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	assert(unlink(policy) == 0);
}

int main(void)
{
	const char conf[] = "store-root = /rw\nro-store-root = /high:/ro\n";

	assert(mkdtemp(root));
	make_dir("/etc");
	make_dir("/etc/selinux");
	write_file("/etc/selinux/semanage.conf", conf, sizeof(conf) - 1);
	assert(semanage_set_root(root) == 0);

	/* Only the read-only store has a policy: it defines the records,
	 * outside a transaction and in one that was begun on a writable
	 * store without a policy. */
	make_dir("/ro");
	make_dir("/ro/store");
	make_dir("/ro/store/active");
	make_dir("/high");
	make_dir("/high/store");
	make_dir("/high/store/active");
	install_policy("test_bool.policy", "/ro/store/active/policy.kern");
	check(0, 1, 0);
	check(1, 1, 0);
	check(0, 1, 0);

	install_policy("test_port.policy", "/ro/store/active/policy.kern");
	for (int transaction = 0; transaction <= 1; transaction++) {
		check_error_retry(transaction, 0);
		if (geteuid() != 0)
			check_error_retry(transaction, 1);
	}
	install_policy("test_bool.policy", "/ro/store/active/policy.kern");

	/* A policy in the writable store shadows the read-only one. */
	make_dir("/rw");
	make_dir("/rw/store");
	make_dir("/rw/store/active");
	install_policy("test_port.policy", "/rw/store/active/policy.kern");
	check(0, 0, 1);
	check(1, 0, 1);

	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	puts("Read-only store policy records and error recovery passed.");
	return 0;
}
