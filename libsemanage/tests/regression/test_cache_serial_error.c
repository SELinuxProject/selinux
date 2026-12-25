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

static unsigned fail_reads, failures;

int __real_semanage_direct_get_serial(semanage_handle_t *sh);
int __wrap_semanage_direct_get_serial(semanage_handle_t *sh);
int __wrap_semanage_direct_get_serial(semanage_handle_t *sh)
{
	if (fail_reads) {
		fail_reads--;
		failures++;
		errno = EIO;
		return -1;
	}
	return __real_semanage_direct_get_serial(sh);
}

static void quiet(void *arg, semanage_handle_t *sh, const char *fmt, ...)
{
	(void)arg;
	(void)sh;
	(void)fmt;
}

static int remove_entry(const char *path, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

static void create_store(const char *root)
{
	char path[256];
	snprintf(path, sizeof(path), "%s/etc", root);
	assert(mkdir(path, 0700) == 0);
	snprintf(path, sizeof(path), "%s/etc/selinux", root);
	assert(mkdir(path, 0700) == 0);
	snprintf(path, sizeof(path), "%s/etc/selinux/semanage.conf", root);
	FILE *fp = fopen(path, "w");
	assert(fp);
	assert(fclose(fp) == 0);
}

int main(void)
{
	char root[] = "/tmp/semanage-cache-serial-XXXXXX";
	semanage_bool_t *boolean;
	semanage_bool_key_t *bool_key;
	semanage_user_t *user;
	semanage_user_key_t *user_key;
	unsigned int count;
	int found;

	assert(mkdtemp(root));
	create_store(root);
	assert(semanage_set_root(root) == 0);
	semanage_handle_t *sh = semanage_handle_create();
	assert(sh);
	semanage_msg_set_callback(sh, quiet, NULL);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 0);
	semanage_set_store_root(sh, "");
	semanage_select_store(sh, "store", SEMANAGE_CON_DIRECT);
	assert(semanage_connect(sh) >= 0);
	assert(semanage_begin_transaction(sh) >= 0);

	/* An uncommitted record in a file database. */
	assert(semanage_bool_create(sh, &boolean) >= 0);
	assert(semanage_bool_set_name(sh, boolean, "first_bool") >= 0);
	semanage_bool_set_value(boolean, 1);
	assert(semanage_bool_key_extract(sh, boolean, &bool_key) >= 0);
	assert(semanage_bool_modify_local(sh, bool_key, boolean) >= 0);

	/* An uncommitted record in a join database. */
	assert(semanage_user_create(sh, &user) >= 0);
	assert(semanage_user_set_name(sh, user, "first_u") >= 0);
	assert(semanage_user_set_prefix(sh, user, "user") >= 0);
	assert(semanage_user_set_mlslevel(sh, user, "s0") >= 0);
	assert(semanage_user_set_mlsrange(sh, user, "s0") >= 0);
	assert(semanage_user_add_role(sh, user, "first_r") >= 0);
	assert(semanage_user_key_extract(sh, user, &user_key) >= 0);
	assert(semanage_user_modify_local(sh, user_key, user) >= 0);
	assert(failures == 0);

	/* One failed read of the serial is an error, not a reason to resync. */
	fail_reads = 1;
	found = 1;
	assert(semanage_bool_exists_local(sh, bool_key, &found) < 0);
	assert(fail_reads == 0 && failures == 1);
	fail_reads = 1;
	assert(semanage_user_exists_local(sh, user_key, &found) < 0);
	assert(fail_reads == 0 && failures == 2);

	/* The records of the transaction are still there afterwards. */
	found = 0;
	assert(semanage_bool_exists_local(sh, bool_key, &found) >= 0);
	assert(found);
	assert(semanage_bool_count_local(sh, &count) >= 0);
	assert(count == 1);
	found = 0;
	assert(semanage_user_exists_local(sh, user_key, &found) >= 0);
	assert(found);
	assert(semanage_user_count_local(sh, &count) >= 0);
	assert(count == 1);
	assert(failures == 2);

	semanage_user_key_free(user_key);
	semanage_user_free(user);
	semanage_bool_key_free(bool_key);
	semanage_bool_free(boolean);
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("Cache serial read errors: 8 cases passed.\n");
	return 0;
}
