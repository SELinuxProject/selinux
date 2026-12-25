/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/magic.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>

/* The /proc that the wrappers below present to the library. */
enum proc_kind {
	OWN_PROC, /* a procfs that has the calling process in it */
	FOREIGN_PROC, /* a procfs of a PID namespace the caller is not in */
	NO_PROC, /* something other than a procfs */
	PROC_KINDS
};

static enum proc_kind proc_kind;
static unsigned int labeled_by_fd, labeled_by_path;

static bool missing(const char *path)
{
	if (proc_kind == OWN_PROC || strncmp(path, "/proc/self", 10) != 0)
		return false;
	errno = ENOENT;
	return true;
}

#define WRAP_STATFS(name, type)                          \
	int __real_##name(const char *path, type *buf);  \
	int __wrap_##name(const char *path, type *buf);  \
	int __wrap_##name(const char *path, type *buf)   \
	{                                                \
		if (strncmp(path, "/proc", 5) != 0)      \
			return __real_##name(path, buf); \
		if (missing(path))                       \
			return -1;                       \
		memset(buf, 0, sizeof(*buf));            \
		if (proc_kind != NO_PROC)                \
			buf->f_type = PROC_SUPER_MAGIC;  \
		return 0;                                \
	}
WRAP_STATFS(statfs, struct statfs)
WRAP_STATFS(statfs64, struct statfs64)

int __wrap_getfilecon_raw(const char *path, char **context);
int __wrap_lgetfilecon_raw(const char *path, char **context);
int __wrap_setfilecon_raw(const char *path, const char *context);
int __wrap_lsetfilecon_raw(const char *path, const char *context);

int __wrap_getfilecon_raw(const char *path, char **context)
{
	*context = NULL;
	if (!missing(path))
		errno = ENODATA;
	return -1;
}

int __wrap_lgetfilecon_raw(const char *path, char **context)
{
	return __wrap_getfilecon_raw(path, context);
}

int __wrap_setfilecon_raw(const char *path, const char *context)
{
	(void)context;
	if (missing(path))
		return -1;
	__atomic_add_fetch(&labeled_by_fd, 1, __ATOMIC_RELAXED);
	return 0;
}

int __wrap_lsetfilecon_raw(const char *path, const char *context)
{
	(void)path;
	(void)context;
	__atomic_add_fetch(&labeled_by_path, 1, __ATOMIC_RELAXED);
	return 0;
}

/*
 * Relabel a tree with the /proc of @before, then with the one of @kind: a
 * process can have another root directory at its second call.
 */
static void run_case(enum proc_kind before, enum proc_kind kind,
		     unsigned int mode, size_t threads)
{
	char root[] = "/tmp/restorecon-foreign-proc-XXXXXX";
	char file[256], fc[256];

	alarm(15);
	assert(mkdtemp(root));
	assert(snprintf(file, sizeof(file), "%s/child", root) > 0);
	assert(snprintf(fc, sizeof(fc), "%s.fc", root) > 0);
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

	unsigned int flags = SELINUX_RESTORECON_RECURSE |
			     SELINUX_RESTORECON_IGNORE_MOUNTS | mode;
	proc_kind = before;
	assert(selinux_restorecon_parallel(root, flags, threads) == 0);
	labeled_by_fd = 0;
	labeled_by_path = 0;
	proc_kind = kind;
	int rc = selinux_restorecon_parallel(root, flags, threads);
	assert(unlink(file) == 0 && rmdir(root) == 0 && unlink(fc) == 0);
	assert(rc == 0);
	/* Only a /proc/self/fd that resolves may be used to reach an object. */
	assert(labeled_by_fd == (kind == OWN_PROC ? 2 : 0));
	assert(labeled_by_path == (kind == OWN_PROC ? 0 : 2));
	selinux_restorecon_set_sehandle(NULL);
}

int main(void)
{
	const size_t threads[] = { 1, 2, 8 };
	const unsigned int modes[] = { 0, SELINUX_RESTORECON_IGNORE_NOENTRY };
	unsigned int cases = 0;

	for (int before = 0; before < PROC_KINDS; before++)
		for (int kind = 0; kind < PROC_KINDS; kind++)
			for (size_t m = 0; m < 2; m++)
				for (size_t t = 0; t < 3; t++) {
					pid_t pid = fork();
					int status;
					assert(pid >= 0);
					if (!pid) {
						run_case(before, kind, modes[m],
							 threads[t]);
						_exit(0);
					}
					assert(waitpid(pid, &status, 0) == pid);
					assert(WIFEXITED(status) &&
					       WEXITSTATUS(status) == 0);
					cases++;
				}
	printf("Restorecon with a foreign /proc: %u cases passed.\n", cases);
	return 0;
}
