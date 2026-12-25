/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include "../restore.h"
#include "../restorecond.h"

#define SKIPPED 77

int debug_mode;
const char *homedir;
volatile sig_atomic_t terminate;
int master_wd = -1;
int run_as_user = 1;
struct restore_opts r_opts;

static unsigned int relabeled;

void exitApp(const char *msg)
{
	perror(msg);
	abort();
}

/* The file contexts are not reloaded here. */
void restore_refresh(struct restore_opts *opts)
{
	(void)opts;
}

int selinux_restorecon(const char *pathname, unsigned int restorecon_flags)
{
	(void)pathname;
	(void)restorecon_flags;
	relabeled++;
	return 0;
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
	char root[] = "/tmp/restorecond-openat2-XXXXXX";
	char dir[256], file[256], link[256], direct[256], linked[256];

	alarm(15);
	if (filter_openat2(answer) < 0)
		_exit(SKIPPED);

	assert(mkdtemp(root));
	assert(snprintf(dir, sizeof(dir), "%s/dir", root) > 0);
	assert(snprintf(file, sizeof(file), "%s/dir/file", root) > 0);
	assert(snprintf(link, sizeof(link), "%s/link", root) > 0);
	assert(snprintf(direct, sizeof(direct), "%s/dir/f*", root) > 0);
	assert(snprintf(linked, sizeof(linked), "%s/link/dir/f*", root) > 0);
	assert(mkdir(dir, 0700) == 0 && symlink(".", link) == 0);
	int fd = open(file, O_CREAT | O_EXCL | O_WRONLY, 0600);
	assert(fd >= 0 && close(fd) == 0);
	fd = inotify_init();
	assert(fd >= 0);

	/* A symlink in the middle of the path is refused either way. */
	watch_list_add(fd, linked);
	assert(watch_list_isempty() && relabeled == 0);

	watch_list_add(fd, direct);
	if (fallback)
		assert(!watch_list_isempty() && relabeled == 1);
	else
		assert(watch_list_isempty() && relabeled == 0);

	watch_list_free(fd);
	assert(close(fd) == 0);
	assert(unlink(file) == 0 && unlink(link) == 0);
	assert(rmdir(dir) == 0 && rmdir(root) == 0);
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
			printf("Watch openat2: skipped, seccomp cannot filter openat2 here.\n");
			return 0;
		}
		assert(WEXITSTATUS(status) == 0);
	}
	printf("Watch openat2: %zu cases passed.\n", i);
	return 0;
}
