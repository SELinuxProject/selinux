/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/selinux.h>

/*
 * The list of customizable types is loaded once, but a load that fails or
 * that is canceled must not be kept, nor keep others from loading it.
 */

/*
 * As in is_customizable_type.c, with the flag that the Makefile sets for
 * both: no cleanup handler with glibc before 2.34 without exceptions.
 */
#if defined(__GLIBC__) && __GLIBC__ == 2 && __GLIBC_MINOR__ < 34 && \
	!(defined(__GNUC__) && defined(__EXCEPTIONS))
#define NO_CLEANUP_HANDLER
#endif

#define CUSTOM_CONTEXT "system_u:object_r:custom_t:s0"
#define OTHER_CONTEXT "system_u:object_r:other_t:s0"

static char policy[] = "/tmp/customizable-load-XXXXXX";
static char contexts[64], types[96];
static bool read_error;
static unsigned int opens;

FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode);
FILE *__real_fopen64(const char *path, const char *mode);
FILE *__wrap_fopen64(const char *path, const char *mode);

/* Return a type with the first read, and fail the second one. */
static ssize_t failing_read(void *cookie, char *buf, size_t size)
{
	static const char first[] = "shared_t\n";
	bool *done = cookie;

	if (*done) {
		errno = ETIMEDOUT;
		return -1;
	}
	*done = true;
	assert(size >= sizeof(first) - 1);
	memcpy(buf, first, sizeof(first) - 1);
	return sizeof(first) - 1;
}

static FILE *open_types(const char *path, const char *mode, bool *handled)
{
	static bool done;

	*handled = false;
	if (strcmp(path, types) != 0 || mode[0] != 'r')
		return NULL;
	__atomic_add_fetch(&opens, 1, __ATOMIC_SEQ_CST);
	if (!read_error)
		return NULL;
	*handled = true;
	done = false;
	return fopencookie(&done, "r",
			   (cookie_io_functions_t){ .read = failing_read });
}

FILE *__wrap_fopen(const char *path, const char *mode)
{
	bool handled;
	FILE *fp = open_types(path, mode, &handled);

	return handled ? fp : __real_fopen(path, mode);
}

FILE *__wrap_fopen64(const char *path, const char *mode)
{
	bool handled;
	FILE *fp = open_types(path, mode, &handled);

	return handled ? fp : __real_fopen64(path, mode);
}

static unsigned int count_fds(void)
{
	DIR *dir = opendir("/proc/self/fd");
	unsigned int num = 0;

	assert(dir);
	while (readdir(dir))
		num++;
	assert(closedir(dir) == 0);
	return num;
}

static void put_types(void)
{
	FILE *fp = fopen(types, "we");

	assert(fp && fputs("shared_t\ncustom_t", fp) >= 0 && fclose(fp) == 0);
}

static void check_loaded(void)
{
	assert(is_context_customizable(CUSTOM_CONTEXT) == 1);
	assert(is_context_customizable(OTHER_CONTEXT) == 0);
}

static void check_fails(int error)
{
	errno = 0;
	assert(is_context_customizable(CUSTOM_CONTEXT) == -1);
	assert(errno == error);
}

static void *load(void *arg)
{
	(void)arg;
	(void)is_context_customizable(CUSTOM_CONTEXT);
	return NULL;
}

/* Cancel a thread that waits for the rest of the file. */
static void test_cancel(void)
{
	static const char part[] = "shared_t\ncus";
	unsigned int fds = count_fds();
	pthread_t thread;
	void *result;
	int fd, left;

	assert(mkfifo(types, 0600) == 0);
	fd = open(types, O_RDWR | O_CLOEXEC);
	assert(fd >= 0);
	assert(write(fd, part, sizeof(part) - 1) == sizeof(part) - 1);
	assert(pthread_create(&thread, NULL, load, NULL) == 0);
	do {
		poll(NULL, 0, 1);
		assert(ioctl(fd, FIONREAD, &left) == 0);
	} while (left > 0);
	/* It has read that part: let it get into the next read. */
	poll(NULL, 0, 50);

	/* Others do not wait for it. */
	assert(unlink(types) == 0 && mkdir(types, 0700) == 0);
	check_fails(EISDIR);

	assert(pthread_cancel(thread) == 0);
	assert(pthread_join(thread, &result) == 0);
	assert(result == PTHREAD_CANCELED);
	assert(close(fd) == 0);
#ifndef NO_CLEANUP_HANDLER
	assert(count_fds() == fds);
#else
	/* The canceled thread has left its stream open. */
	assert(count_fds() == fds + 1);
#endif

	assert(rmdir(types) == 0);
	put_types();
	check_loaded();
}

/* A directory can be opened, but not read. */
static void test_directory(void)
{
	assert(mkdir(types, 0700) == 0);
	check_fails(EISDIR);
	check_fails(EISDIR);
	assert(rmdir(types) == 0);
	put_types();
	check_loaded();
}

/* An error after some of the types must not result in a shorter list. */
static void test_read_error(void)
{
	put_types();
	read_error = true;
	check_fails(ETIMEDOUT);
	check_fails(ETIMEDOUT);
	read_error = false;
	check_loaded();
	/* Once loaded the file is not needed any more. */
	assert(opens == 3);
	assert(truncate(types, 0) == 0);
	check_loaded();
	assert(opens == 3);
}

/* Enough types for the list to grow, with and without a race to load it. */
static void test_many(void)
{
	pthread_t threads[8];
	char context[64];
	FILE *fp = fopen(types, "we");

	assert(fp);
	for (unsigned int i = 0; i < 1000; i++)
		assert(fprintf(fp, "type%u_t\n", i) > 0);
	assert(fclose(fp) == 0);

	for (unsigned int i = 0; i < 8; i++)
		assert(pthread_create(&threads[i], NULL, load, NULL) == 0);
	for (unsigned int i = 0; i < 8; i++)
		assert(pthread_join(threads[i], NULL) == 0);
	for (unsigned int i = 0; i < 1001; i++) {
		snprintf(context, sizeof(context), "u:r:type%u_t:s0", i);
		assert(is_context_customizable(context) == (i < 1000));
	}
}

int main(void)
{
	void (*const tests[])(void) = { test_cancel, test_directory,
					test_read_error, test_many };
	const size_t num = sizeof(tests) / sizeof(tests[0]);

	assert(mkdtemp(policy));
	assert(snprintf(contexts, sizeof(contexts), "%s/contexts", policy) > 0);
	assert(snprintf(types, sizeof(types), "%s/customizable_types",
			contexts) > 0);
	assert(mkdir(contexts, 0700) == 0);
	assert(selinux_set_policy_root(policy) == 0);

	/* The list is loaded once per process: one process per test. */
	for (size_t i = 0; i < num; i++) {
		pid_t pid = fork();
		int status;

		assert(pid >= 0);
		if (!pid) {
			alarm(20);
			tests[i]();
			_exit(0);
		}
		assert(waitpid(pid, &status, 0) == pid);
		assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		assert(unlink(types) == 0);
	}

	assert(rmdir(contexts) == 0 && rmdir(policy) == 0);
	printf("Customizable types load: %zu cases passed.\n", num);
	return 0;
}
