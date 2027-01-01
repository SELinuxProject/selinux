/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <ftw.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <semanage/semanage.h>

/*
 * The files that a commit installs are there for everybody to read, and
 * libselinux reads the file of the next configuration root in place of one
 * that it cannot get to.  So the directories that a commit makes for the
 * installed files can be searched by everybody, under any umask, while only
 * the owner gets into the module store.  That also holds where store-root
 * is the directory that the policy is installed into.
 */

static char root[] = "/tmp/semanage-dir-mode-XXXXXX";

/* The test root, then @dir, then @name. */
static const char *in_root(const char *dir, const char *name)
{
	static char buf[PATH_MAX];

	assert(snprintf(buf, sizeof(buf), "%s%s%s", root, dir, name) <
	       (int)sizeof(buf));
	return buf;
}

static void check_mode(const char *dir, const char *name, mode_t expected)
{
	const char *path = in_root(dir, name);
	struct stat sb;

	if (stat(path, &sb) != 0) {
		perror(path);
		exit(EXIT_FAILURE);
	}
	if ((sb.st_mode & 07777) != expected) {
		fprintf(stderr, "%s: mode %04o, expected %04o\n", path,
			(unsigned int)(sb.st_mode & 07777),
			(unsigned int)expected);
		exit(EXIT_FAILURE);
	}
}

static int remove_entry(const char *path,
			__attribute__((unused)) const struct stat *sb,
			__attribute__((unused)) int type,
			__attribute__((unused)) struct FTW *ftw)
{
	return remove(path);
}

/* Without privileges, each failed chown to root would be logged. */
static void mute(__attribute__((unused)) void *arg,
		 __attribute__((unused)) semanage_handle_t *sh,
		 __attribute__((unused)) const char *fmt, ...)
{
}

/*
 * A first commit, made under a restrictive umask, on a system that keeps
 * semanage.conf in /usr/lib/selinux and has no /etc/selinux yet.
 */
static void check_first_commit(const char *store_root, bool is_install_root,
			       bool read_first)
{
	const char conf[] = "relabel_store = false\n"
			    "[sefcontext_compile]\npath = /bin/true\n[end]\n";
	semanage_bool_key_t *key;
	semanage_handle_t *sh;
	int exists;
	FILE *fp;

	assert(mkdtemp(root));
	assert(mkdir(in_root("/usr", ""), 0755) == 0);
	assert(mkdir(in_root("/usr/lib", ""), 0755) == 0);
	assert(mkdir(in_root("/usr/lib/selinux", ""), 0755) == 0);
	fp = fopen(in_root("/usr/lib/selinux", "/semanage.conf"), "w");
	assert(fp);
	assert(fputs(conf, fp) >= 0);
	assert(fclose(fp) == 0);
	umask(0077);

	assert(semanage_set_root(root) == 0);
	sh = semanage_handle_create();
	assert(sh);
	semanage_msg_set_callback(sh, mute, NULL);
	semanage_set_store_root(sh, store_root);
	semanage_select_store(sh, "targeted", SEMANAGE_CON_DIRECT);
	semanage_set_reload(sh, 0);
	semanage_set_check_contexts(sh, 0);
	assert(semanage_connect(sh) >= 0);

	/* A query needs a lock file, and makes the store root to hold it. */
	if (read_first) {
		assert(semanage_bool_key_create(sh, "b", &key) >= 0);
		assert(semanage_bool_exists_local(sh, key, &exists) >= 0);
		semanage_bool_key_free(key);
		check_mode(store_root, "/targeted/semanage.read.LOCK", 0600);
	}

	assert(semanage_begin_transaction(sh) >= 0);
	assert(semanage_module_install_file(sh, "test_handle.cil") >= 0);
	assert(semanage_commit(sh) >= 0);
	assert(umask(0077) == 0077);

	/* Everybody can get to the installed policy. */
	check_mode("/etc", "", 0755);
	check_mode("/etc/selinux", "", 0755);
	check_mode("/etc/selinux", "/targeted", 0755);
	check_mode("/etc/selinux", "/targeted/policy", 0755);
	check_mode("/etc/selinux", "/targeted/contexts", 0755);
	check_mode("/etc/selinux", "/targeted/contexts/files", 0755);
	check_mode("/etc/selinux", "/targeted/contexts/files/file_contexts",
		   0644);

	/* Nobody but the owner can get into the module store. */
	if (!is_install_root)
		check_mode(store_root, "/targeted", 0700);
	check_mode(store_root, "/final", 0700);
	check_mode(store_root, "/targeted/semanage.read.LOCK", 0600);
	check_mode(store_root, "/targeted/semanage.trans.LOCK", 0600);
	check_mode(store_root, "/targeted/active", 0700);
	check_mode(store_root, "/targeted/active/modules", 0700);
	check_mode(store_root, "/targeted/active/modules/400", 0700);
	check_mode(store_root, "/targeted/active/modules/400/test_handle",
		   0700);

	/* A directory that is already there keeps the mode it has. */
	assert(chmod(in_root("/etc/selinux", "/targeted/policy"), 0750) == 0);
	semanage_set_rebuild(sh, 1);
	assert(semanage_begin_transaction(sh) >= 0);
	assert(semanage_commit(sh) >= 0);
	check_mode("/etc/selinux", "/targeted/policy", 0750);

	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
}

int main(void)
{
	static const struct {
		const char *store_root;
		bool is_install_root;
	} cases[] = {
		{ "/var/lib/selinux", false },
		{ "/etc/selinux", true },
		{ "/etc/selinux/", true },
		{ "/etc/selinux/store", false },
	};

	/* The library sets up its store paths only once in a process. */
	for (size_t i = 0; i < 2 * sizeof(cases) / sizeof(cases[0]); i++) {
		int status;
		pid_t pid = fork();

		assert(pid >= 0);
		if (!pid) {
			check_first_commit(cases[i / 2].store_root,
					   cases[i / 2].is_install_root, i % 2);
			_exit(0);
		}
		assert(waitpid(pid, &status, 0) == pid);
		assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	}

	puts("Modes of the directories created by a commit: passed.");
	return 0;
}
