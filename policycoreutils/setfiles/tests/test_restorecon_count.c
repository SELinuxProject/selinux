/* SPDX-License-Identifier: CC0-1.0 */
/*
 * Run restorecon's main() against a stand-in for selinux_restorecon(3) and
 * check what -c reports for several pathnames.  Each pathname is the number
 * of files the stand-in relabels for it, and a trailing '!' makes that call
 * fail afterwards.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/selinux.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>

#define MAX_ARGS 8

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
long unsigned __wrap_selinux_restorecon_get_relabeled_files(void);

/* As in libselinux, the count of the most recent call only. */
static long unsigned relabeled_files;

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
	char *end;

	(void)nthreads;
	assert(restorecon_flags & SELINUX_RESTORECON_COUNT_RELABELED);
	relabeled_files = strtoul(pathname, &end, 10);
	return *end == '!' ? -1 : 0;
}

long unsigned __wrap_selinux_restorecon_get_relabeled_files(void)
{
	return relabeled_files;
}

struct test_case {
	const char *argv[MAX_ARGS];
	const char *input;
	long unsigned relabeled;
	int status;
};

static const struct test_case tests[] = {
	{ { "restorecon", "-c", "1", "1", "0" }, NULL, 2, 0 },
	{ { "restorecon", "-c", "0", "2", "3" }, NULL, 5, 0 },
	{ { "restorecon", "-c", "1" }, NULL, 1, 0 },
	{ { "restorecon", "-c", "0", "0" }, NULL, 0, 1 },
	{ { "restorecon", "-c", "1", "2!", "0" }, NULL, 3, 255 },
	{ { "restorecon", "-c", "-f", "-" }, "1\n1\n0\n", 2, 0 },
};

static void run_case(const struct test_case *test)
{
	char output[64] = "", expected[64];
	size_t len = 0;
	ssize_t rc;
	int out[2], status;
	pid_t pid;

	assert(pipe(out) == 0);
	pid = fork();
	assert(pid >= 0);
	if (!pid) {
		char *argv[MAX_ARGS + 1] = { NULL };
		int in[2], argc;

		alarm(15);
		for (argc = 0; argc < MAX_ARGS && test->argv[argc]; argc++)
			assert((argv[argc] = strdup(test->argv[argc])));
		if (test->input) {
			len = strlen(test->input);
			assert(pipe(in) == 0);
			assert(write(in[1], test->input, len) == (ssize_t)len);
			assert(dup2(in[0], STDIN_FILENO) == STDIN_FILENO);
			assert(close(in[0]) == 0 && close(in[1]) == 0);
		}
		assert(dup2(out[1], STDOUT_FILENO) == STDOUT_FILENO);
		assert(close(out[0]) == 0 && close(out[1]) == 0);
		exit(__real_main(argc, argv));
	}
	assert(close(out[1]) == 0);
	while ((rc = read(out[0], output + len, sizeof(output) - 1 - len)) > 0)
		len += rc;
	assert(rc == 0 && close(out[0]) == 0);
	assert(waitpid(pid, &status, 0) == pid);
	assert(snprintf(expected, sizeof(expected), "Relabeled %lu files\n",
			test->relabeled) > 0);
	assert(strcmp(output, expected) == 0);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == test->status);
}

int __wrap_main(void)
{
	unsigned int cases = 0;

	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		run_case(&tests[i]);
		cases++;
	}
	printf("Restorecon relabeled counts: %u cases passed.\n", cases);
	return 0;
}
