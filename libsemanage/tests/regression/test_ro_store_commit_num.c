/* SPDX-License-Identifier: CC0-1.0 */
/*
 * A connected client compares commit numbers to decide whether the records
 * it has cached are still current. With ro-store-root, the commits to the
 * writable store therefore have to continue from the commit number of the
 * read-only store instead of starting again at 1.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <ftw.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <semanage/semanage.h>

#define RO_STORE_ROOT "/usr/lib/selinux"

/* The policy has no file contexts, so there is nothing to compile. */
static const char conf[] = "module-store = direct\n"
			   "relabel_store = false\n"
			   "disable-genhomedircon = true\n"
			   "[sefcontext_compile]\n"
			   "path = /bin/true\n"
			   "[end]\n";

static char policy[] =
	"(handleunknown allow)\n"
	"(mls true)\n"
	"(sid security)\n"
	"(sidorder (security))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(user system_u)\n"
	"(userrole system_u object_r)\n"
	"(userlevel system_u (s0))\n"
	"(userrange system_u ((s0) (s0)))\n"
	"(role object_r)\n"
	"(roletype object_r test_t)\n"
	"(type test_t)\n"
	"(sidcontext security (system_u object_r test_t ((s0) (s0))))\n"
	"(class test_class (test_perm))\n"
	"(classorder (test_class))\n"
	"(allow test_t self (test_class (test_perm)))\n"
	"(boolean test_bool false)\n";

static char root[] = "/tmp/semanage-ro-store-XXXXXX";

static void write_conf(const char *ro_store_root)
{
	char path[PATH_MAX];
	FILE *fp;

	snprintf(path, sizeof(path), "%s/etc", root);
	assert(mkdir(path, 0700) == 0 || errno == EEXIST);
	snprintf(path, sizeof(path), "%s/etc/selinux", root);
	assert(mkdir(path, 0700) == 0 || errno == EEXIST);
	snprintf(path, sizeof(path), "%s/etc/selinux/semanage.conf", root);
	fp = fopen(path, "w");
	assert(fp);
	assert(fputs(conf, fp) >= 0);
	if (ro_store_root)
		assert(fprintf(fp, "ro-store-root = %s\n", ro_store_root) > 0);
	assert(fclose(fp) == 0);
}

static int remove_entry(const char *path,
			__attribute__((unused)) const struct stat *sb,
			__attribute__((unused)) int type,
			__attribute__((unused)) struct FTW *ftw)
{
	return remove(path);
}

static semanage_handle_t *connect_store(const char *store_root)
{
	semanage_handle_t *sh = semanage_handle_create();

	assert(sh);
	/* Without privileges, libsemanage complains about file ownership. */
	semanage_msg_set_callback(sh, NULL, NULL);
	semanage_select_store(sh, "test", SEMANAGE_CON_DIRECT);
	if (store_root)
		semanage_set_store_root(sh, store_root);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 0);
	semanage_set_check_contexts(sh, 0);
	assert(semanage_connect(sh) >= 0);
	return sh;
}

static void disconnect_store(semanage_handle_t *sh)
{
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
}

/* The store paths are set once per process, so every client is a process. */
static void run_client(void (*client)(int), int arg)
{
	int status;
	pid_t pid = fork();

	assert(pid >= 0);
	if (pid == 0) {
		client(arg);
		_exit(0);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* The vendor: one commit to the store that becomes the read-only one. */
static void commit_vendor_store(__attribute__((unused)) int arg)
{
	semanage_handle_t *sh = connect_store(RO_STORE_ROOT);
	int rc;

	assert(semanage_begin_transaction(sh) >= 0);
	rc = semanage_module_install(sh, policy, strlen(policy), "base", "cil");
	assert(rc >= 0);
	assert(semanage_commit(sh) >= 0);
	disconnect_store(sh);
}

/* The administrator: one commit to the writable store. */
static void commit_local_boolean(int value)
{
	semanage_handle_t *sh = connect_store(NULL);
	semanage_bool_t *boolean;
	semanage_bool_key_t *key;

	assert(semanage_begin_transaction(sh) >= 0);
	assert(semanage_bool_create(sh, &boolean) >= 0);
	assert(semanage_bool_set_name(sh, boolean, "test_bool") >= 0);
	semanage_bool_set_value(boolean, value);
	assert(semanage_bool_key_extract(sh, boolean, &key) >= 0);
	assert(semanage_bool_modify_local(sh, key, boolean) >= 0);
	semanage_bool_key_free(key);
	semanage_bool_free(boolean);
	assert(semanage_commit(sh) >= 0);
	disconnect_store(sh);
}

/* Returns the commit number and the value of test_bool, -1 if not set. */
static int list_local_boolean(semanage_handle_t *sh, int *value)
{
	semanage_bool_t **booleans;
	unsigned int i, count;
	int commit_number = semanage_bool_list_local(sh, &booleans, &count);

	assert(commit_number >= 0);
	assert(count <= 1);
	*value = -1;
	for (i = 0; i < count; i++) {
		*value = semanage_bool_get_value(booleans[i]);
		semanage_bool_free(booleans[i]);
	}
	free(booleans);
	return commit_number;
}

/*
 * A client stays connected while the writable store receives as many
 * commits as the read-only store has had: numbered from 1, the last of
 * them would get the number under which the client cached its records.
 */
static void test_open_connection(int commits)
{
	semanage_handle_t *sh;
	int i, before, after, value;

	assert(mkdtemp(root));
	assert(semanage_set_root(root) == 0);

	write_conf(NULL);
	for (i = 0; i < commits; i++)
		run_client(commit_vendor_store, i);

	write_conf(RO_STORE_ROOT);
	sh = connect_store(NULL);
	before = list_local_boolean(sh, &value);
	assert(before == commits);
	assert(value == -1);

	for (i = 0; i < commits; i++)
		run_client(commit_local_boolean, i == commits - 1);

	after = list_local_boolean(sh, &value);
	assert(after > before);
	assert(value == 1);
	disconnect_store(sh);

	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
}

int main(void)
{
	int commits;

	for (commits = 1; commits <= 2; commits++)
		run_client(test_open_connection, commits);
	printf("ro-store-root commit numbers: %d cases passed.\n", commits - 1);
	return 0;
}
