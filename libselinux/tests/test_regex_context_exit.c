#define _GNU_SOURCE
#define PCRE2_CODE_UNIT_WIDTH 8
#include <assert.h>
#include <pcre2.h>
#include <pthread.h>
#include <selinux/label.h>
#include <selinux/selinux.h>
#include <semaphore.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * Library destructors also run from exit(), which does not wait for other
 * threads. Park a worker inside pcre2_compile() or pcre2_match(), let the
 * main thread exit, and fail if the context the worker was handed is freed.
 */

enum { PARK_NOWHERE, PARK_IN_COMPILE, PARK_IN_MATCH };

static unsigned park_in, jit;
static const void *in_use;
static sem_t parked;
static struct selabel_handle *handle;
static char path[] = "/tmp/selinux-regex-context-exit-XXXXXX";

pcre2_code *__wrap_pcre2_compile_8(PCRE2_SPTR pattern, PCRE2_SIZE length,
				   uint32_t options, int *errorcode,
				   PCRE2_SIZE *erroroffset,
				   pcre2_compile_context *context);
int __wrap_pcre2_match_8(const pcre2_code *code, PCRE2_SPTR subject,
			 PCRE2_SIZE length, PCRE2_SIZE start, uint32_t options,
			 pcre2_match_data *data, pcre2_match_context *context);
void __wrap_pcre2_compile_context_free_8(pcre2_compile_context *context);
void __wrap_pcre2_match_context_free_8(pcre2_match_context *context);

static void __attribute__((noreturn)) park(const void *context)
{
	assert(context);
	in_use = context;
	assert(sem_post(&parked) == 0);
	for (;;)
		pause();
}

static void check_not_in_use(const void *context, const char *kind)
{
	if (context && context == in_use) {
		dprintf(STDERR_FILENO,
			"regex-context-exit: %s context freed while in use\n",
			kind);
		_exit(1);
	}
}

pcre2_code *__real_pcre2_compile_8(PCRE2_SPTR, PCRE2_SIZE, uint32_t, int *,
				   PCRE2_SIZE *, pcre2_compile_context *);
pcre2_code *__wrap_pcre2_compile_8(PCRE2_SPTR pattern, PCRE2_SIZE length,
				   uint32_t options, int *errorcode,
				   PCRE2_SIZE *erroroffset,
				   pcre2_compile_context *context)
{
	if (park_in == PARK_IN_COMPILE)
		park(context);
	return __real_pcre2_compile_8(pattern, length, options, errorcode,
				      erroroffset, context);
}

int __real_pcre2_match_8(const pcre2_code *, PCRE2_SPTR, PCRE2_SIZE, PCRE2_SIZE,
			 uint32_t, pcre2_match_data *, pcre2_match_context *);
int __wrap_pcre2_match_8(const pcre2_code *code, PCRE2_SPTR subject,
			 PCRE2_SIZE length, PCRE2_SIZE start, uint32_t options,
			 pcre2_match_data *data, pcre2_match_context *context)
{
	if (park_in == PARK_IN_MATCH)
		park(context);
	return __real_pcre2_match_8(code, subject, length, start, options, data,
				    context);
}

void __real_pcre2_compile_context_free_8(pcre2_compile_context *);
void __wrap_pcre2_compile_context_free_8(pcre2_compile_context *context)
{
	check_not_in_use(context, "compile");
	__real_pcre2_compile_context_free_8(context);
}

void __real_pcre2_match_context_free_8(pcre2_match_context *);
void __wrap_pcre2_match_context_free_8(pcre2_match_context *context)
{
	check_not_in_use(context, "match");
	__real_pcre2_match_context_free_8(context);
}

static void lookup(void)
{
	char *context = NULL;

	assert(selabel_lookup_raw(handle, &context, "/test/file", 0) == 0);
	assert(!strcmp(context, "system_u:object_r:test_t:s0"));
	freecon(context);
}

static void *worker(void *unused)
{
	(void)unused;
	lookup();
	return NULL;
}

static void __attribute__((noreturn)) exit_with_parked_worker(unsigned where)
{
	struct selinux_opt opts[] = {
		{ SELABEL_OPT_PATH, path },
		{ SELABEL_OPT_BASEONLY, "1" },
		{ SELABEL_OPT_JIT, jit ? "1" : NULL },
	};
	pthread_t thread;

	/* Do not hang if the worker never reaches the parking call. */
	alarm(60);
	assert(sem_init(&parked, 0, 0) == 0);
	handle = selabel_open(SELABEL_CTX_FILE, opts, 3);
	assert(handle);
	/* The regex is compiled by the first lookup that needs it. */
	if (where == PARK_IN_MATCH)
		lookup();
	park_in = where;
	assert(pthread_create(&thread, NULL, worker, NULL) == 0);
	assert(sem_wait(&parked) == 0);
	exit(0);
}

int main(void)
{
	unsigned where, cases = 0;
	int fd, status;
	pid_t pid;
	FILE *fp;

	fd = mkstemp(path);
	assert(fd >= 0);
	fp = fdopen(fd, "we");
	assert(fp && fputs("/test/.* system_u:object_r:test_t:s0\n", fp) >= 0 &&
	       fclose(fp) == 0);
	for (jit = 0; jit < 2; jit++) {
		for (where = PARK_IN_COMPILE; where <= PARK_IN_MATCH; where++) {
			pid = fork();
			assert(pid >= 0);
			if (!pid)
				exit_with_parked_worker(where);
			assert(waitpid(pid, &status, 0) == pid);
			assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
			cases++;
		}
	}
	assert(unlink(path) == 0);
	printf("regex-context-exit: %u scenarios passed\n", cases);
	return 0;
}
