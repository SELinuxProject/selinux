/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>

#define SKIPPED 77

static unsigned int labeled;

int __wrap_getfilecon_raw(const char *path, char **context);
int __wrap_lgetfilecon_raw(const char *path, char **context);
int __wrap_setfilecon_raw(const char *path, const char *context);
int __wrap_lsetfilecon_raw(const char *path, const char *context);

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
	labeled++;
	return 0;
}

int __wrap_lsetfilecon_raw(const char *path, const char *context)
{
	return __wrap_setfilecon_raw(path, context);
}

/* Let openat2(2) fail with @answer; every other system call is allowed. */
static int filter_openat2(int answer)
{
#ifdef __NR_openat2
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat2, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | answer),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog program = {
		.len = sizeof(filter) / sizeof(filter[0]),
		.filter = filter,
	};

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
		return -1;
	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
#else
	(void)answer;
	return -1;
#endif
}

static void run_case(int answer, bool fallback)
{
	char root[] = "/tmp/restorecon-openat2-XXXXXX";
	char dir[256], file[256], link[256], linked[256], fc[256];
	unsigned int flags = SELINUX_RESTORECON_RECURSE |
			     SELINUX_RESTORECON_IGNORE_MOUNTS |
			     SELINUX_RESTORECON_SET_SPECFILE_CTX;

	alarm(15);
	if (filter_openat2(answer) < 0)
		_exit(SKIPPED);

	assert(mkdtemp(root));
	assert(snprintf(dir, sizeof(dir), "%s/dir", root) > 0);
	assert(snprintf(file, sizeof(file), "%s/dir/file", root) > 0);
	assert(snprintf(link, sizeof(link), "%s/link", root) > 0);
	assert(snprintf(linked, sizeof(linked), "%s/link/file", root) > 0);
	assert(snprintf(fc, sizeof(fc), "%s.fc", root) > 0);
	assert(mkdir(dir, 0700) == 0 && symlink("dir", link) == 0);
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

	if (fallback) {
		assert(selinux_restorecon(dir, flags) == 0);
		assert(labeled == 2);
		/* The older lookup refuses an intermediate symlink as well. */
		assert(selinux_restorecon(linked, flags) == -1);
		assert(errno == ELOOP && labeled == 2);
	} else {
		assert(selinux_restorecon(dir, flags) == -1);
		assert(errno == answer && labeled == 0);
	}

	assert(unlink(file) == 0 && unlink(link) == 0 && unlink(fc) == 0);
	assert(rmdir(dir) == 0 && rmdir(root) == 0);
	selinux_restorecon_set_sehandle(NULL);
}

int main(void)
{
	const struct {
		int answer;
		bool fallback;
	} cases[] = {
		{ ENOSYS, true },  { EINVAL, true }, { EPERM, true },
		{ EACCES, false }, { ELOOP, false },
	};
	size_t i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		pid_t pid = fork();
		int status;
		assert(pid >= 0);
		if (!pid) {
			run_case(cases[i].answer, cases[i].fallback);
			_exit(0);
		}
		assert(waitpid(pid, &status, 0) == pid);
		assert(WIFEXITED(status));
		if (WEXITSTATUS(status) == SKIPPED) {
			printf("Restorecon openat2: skipped, seccomp cannot filter openat2 here.\n");
			return 0;
		}
		assert(WEXITSTATUS(status) == 0);
	}
	printf("Restorecon openat2: %zu cases passed.\n", i);
	return 0;
}
