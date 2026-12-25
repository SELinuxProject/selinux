/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>

int __wrap_getfilecon_raw(const char *path, char **context);
int __wrap_lgetfilecon_raw(const char *path, char **context);
int __wrap_setfilecon_raw(const char *path, const char *context);
int __wrap_lsetfilecon_raw(const char *path, const char *context);

/* Every file is unlabeled, so every file visited is relabeled. */
int __wrap_getfilecon_raw(const char *path, char **context)
{
	(void)path;
	*context = NULL;
	errno = ENODATA;
	return -1;
}

int __wrap_lgetfilecon_raw(const char *path, char **context)
{
	return __wrap_getfilecon_raw(path, context);
}

int __wrap_setfilecon_raw(const char *path, const char *context)
{
	(void)path;
	(void)context;
	return 0;
}

int __wrap_lsetfilecon_raw(const char *path, const char *context)
{
	return __wrap_setfilecon_raw(path, context);
}

enum test_case {
	SUCCESSIVE_FILE,
	RECURSIVE_DIRECTORY,
	MISSING_FILE,
	MISSING_REALPATH_FILE,
	MISSING_REALPATH_PARENT,
	CASE_COUNT
};

static void run_case(size_t threads, enum test_case test)
{
	char root[] = "/tmp/restorecon-relabeled-XXXXXX";
	char file[256], fc[256], missing[256], missing_parent[256];
	unsigned int flags = SELINUX_RESTORECON_IGNORE_MOUNTS |
			     SELINUX_RESTORECON_SET_SPECFILE_CTX |
			     SELINUX_RESTORECON_SKIP_DIGEST |
			     SELINUX_RESTORECON_COUNT_RELABELED;
	unsigned long expected = 0;
	const char *path = file;

	alarm(15);
	assert(mkdtemp(root));
	assert(snprintf(file, sizeof(file), "%s/child", root) > 0);
	assert(snprintf(fc, sizeof(fc), "%s.fc", root) > 0);
	assert(snprintf(missing, sizeof(missing), "%s/missing", root) > 0);
	assert(snprintf(missing_parent, sizeof(missing_parent),
			"%s/missing/child", root) > 0);
	int fd = open(file, O_CREAT | O_EXCL | O_WRONLY, 0600);
	assert(fd >= 0 && close(fd) == 0);
	FILE *fp = fopen(fc, "w");
	assert(fp);
	assert(fprintf(fp, "%s(/.*)? system_u:object_r:test_t:s0\n", root) > 0);
	assert(fclose(fp) == 0);
	struct selinux_opt option = { SELABEL_OPT_PATH, fc };
	struct selabel_handle *handle =
		selabel_open(SELABEL_CTX_FILE, &option, 1);
	assert(handle);
	selinux_restorecon_set_sehandle(handle);

	/* Seed a nonzero count that the call under test must not keep. */
	assert(selinux_restorecon(file, flags) == 0);
	assert(selinux_restorecon_get_relabeled_files() == 1);

	switch (test) {
	case SUCCESSIVE_FILE:
		expected = 1;
		break;
	case RECURSIVE_DIRECTORY:
		path = root;
		flags |= SELINUX_RESTORECON_RECURSE;
		expected = 2;
		break;
	case MISSING_REALPATH_PARENT:
		path = missing_parent;
		flags |= SELINUX_RESTORECON_REALPATH;
		flags |= SELINUX_RESTORECON_IGNORE_NOENTRY;
		break;
	case MISSING_REALPATH_FILE:
		flags |= SELINUX_RESTORECON_REALPATH;
		/* fall through */
	case MISSING_FILE:
		path = missing;
		flags |= SELINUX_RESTORECON_IGNORE_NOENTRY;
		break;
	case CASE_COUNT:
		abort();
	}
	int rc = threads == 1 ?
			 selinux_restorecon(path, flags) :
			 selinux_restorecon_parallel(path, flags, threads);
	assert(rc == 0);
	assert(selinux_restorecon_get_relabeled_files() == expected);
	assert(unlink(file) == 0 && rmdir(root) == 0 && unlink(fc) == 0);
	selinux_restorecon_set_sehandle(NULL);
}

int main(void)
{
	const size_t threads[] = { 1, 2 };
	unsigned int cases = 0;
	for (size_t i = 0; i < sizeof(threads) / sizeof(threads[0]); i++) {
		for (int test = 0; test < CASE_COUNT; test++) {
			pid_t pid = fork();
			int status;
			assert(pid >= 0);
			if (!pid) {
				run_case(threads[i], test);
				_exit(0);
			}
			assert(waitpid(pid, &status, 0) == pid);
			assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
			cases++;
		}
	}
	printf("Restorecon relabeled counts: %u cases passed.\n", cases);
	return 0;
}
