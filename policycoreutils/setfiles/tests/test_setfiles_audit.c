/* SPDX-License-Identifier: CC0-1.0 */
/*
 * Run setfiles' main() on "/" against stand-ins for selinux_restorecon(3)
 * and libaudit, and check the result of the audit record for the mass
 * relabel.  With -C a file that cannot be labeled is counted and the walk
 * goes on, and the record must still say that the relabel failed.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <libaudit.h>
#include <selinux/selinux.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>

#define MAX_ARGS 6

int __real_main(int argc, char **argv);
int __wrap_main(void);
int __wrap_is_selinux_enabled(void);
struct selabel_handle *__wrap_selabel_open(unsigned int backend,
					   const struct selinux_opt *opts,
					   unsigned nopts);
void __wrap_selabel_close(struct selabel_handle *handle);
void __wrap_selinux_restorecon_set_sehandle(struct selabel_handle *handle);
int __wrap_selinux_restorecon_parallel(const char *pathname,
				       unsigned int restorecon_flags,
				       size_t nthreads);
long unsigned __wrap_selinux_restorecon_get_skipped_errors(void);
int __wrap_audit_open(void);
void __wrap_audit_close(int fd);
int __wrap_audit_log_user_message(int audit_fd, int type, const char *message,
				  const char *hostname, const char *addr,
				  const char *tty, int result);

struct test_case {
	const char *argv[MAX_ARGS];
	/* what the walk returns, and the files that it could not label */
	int walk_rc;
	long unsigned skipped;
	/* "S" for a record of success, "F" for one of failure, "" for none */
	const char *records;
	int status;
};

static const struct test_case *current;
static int record_fd = -1;

int __wrap_is_selinux_enabled(void)
{
	return 1;
}

struct selabel_handle *__wrap_selabel_open(unsigned int backend,
					   const struct selinux_opt *opts,
					   unsigned nopts)
{
	static long handle;

	(void)backend;
	(void)opts;
	(void)nopts;
	return (void *)&handle;
}

void __wrap_selabel_close(struct selabel_handle *handle)
{
	(void)handle;
}

void __wrap_selinux_restorecon_set_sehandle(struct selabel_handle *handle)
{
	(void)handle;
}

int __wrap_selinux_restorecon_parallel(const char *pathname,
				       unsigned int restorecon_flags,
				       size_t nthreads)
{
	(void)nthreads;
	assert(strcmp(pathname, "/") == 0);
	assert(restorecon_flags & SELINUX_RESTORECON_MASS_RELABEL);
	/* files are only skipped and counted when the caller asks for it */
	if (current->skipped)
		assert(restorecon_flags & SELINUX_RESTORECON_COUNT_ERRORS);
	return current->walk_rc;
}

long unsigned __wrap_selinux_restorecon_get_skipped_errors(void)
{
	return current->skipped;
}

int __wrap_audit_open(void)
{
	return record_fd;
}

void __wrap_audit_close(int fd)
{
	assert(fd == record_fd);
}

int __wrap_audit_log_user_message(int audit_fd, int type, const char *message,
				  const char *hostname, const char *addr,
				  const char *tty, int result)
{
	(void)hostname;
	(void)addr;
	(void)tty;
	assert(audit_fd == record_fd);
	assert(type == 2309); /* AUDIT_FS_RELABEL */
	assert(strcmp(message, "op=mass relabel") == 0);
	assert(write(record_fd, result ? "S" : "F", 1) == 1);
	return 1;
}

/* The spec file is not read by the stand-ins, but has to be a file. */
#define SPEC "/proc/self/exe"

static const struct test_case tests[] = {
	{ { "setfiles", SPEC, "/" }, 0, 0, "S", 0 },
	{ { "setfiles", SPEC, "/" }, -1, 0, "F", 255 },
	{ { "setfiles", "-C", SPEC, "/" }, 0, 0, "S", 0 },
	{ { "setfiles", "-C", SPEC, "/" }, 0, 2, "F", 1 },
	{ { "setfiles", "-C", SPEC, "/" }, -1, 2, "F", 255 },
	/* nothing is relabeled with -n, and nothing is recorded */
	{ { "setfiles", "-n", SPEC, "/" }, 0, 0, "", 0 },
};

static void run_case(const struct test_case *test)
{
	char records[8] = "";
	size_t len = 0;
	ssize_t rc;
	int out[2], status;
	pid_t pid;

	assert(pipe(out) == 0);
	pid = fork();
	assert(pid >= 0);
	if (!pid) {
		char *argv[MAX_ARGS + 1] = { NULL };
		int argc;

		alarm(15);
		for (argc = 0; argc < MAX_ARGS && test->argv[argc]; argc++)
			assert((argv[argc] = strdup(test->argv[argc])));
		assert(close(out[0]) == 0);
		current = test;
		record_fd = out[1];
		exit(__real_main(argc, argv));
	}
	assert(close(out[1]) == 0);
	while ((rc = read(out[0], records + len, sizeof(records) - 1 - len)) >
	       0)
		len += rc;
	assert(rc == 0 && close(out[0]) == 0);
	assert(waitpid(pid, &status, 0) == pid);
	assert(strcmp(records, test->records) == 0);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == test->status);
}

int __wrap_main(void)
{
	unsigned int cases = 0;

	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		run_case(&tests[i]);
		cases++;
	}
	printf("setfiles mass relabel audit records: %u cases passed.\n",
	       cases);
	return 0;
}
