/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <semanage/handle.h>
#include "handle.h"
#include "semanage_conf.h"

/*
 * While armed, every block returned by realloc() is followed by these two
 * words.  Code that walks past the end of an argument vector looking for its
 * NULL terminator then calls free(&poison) and stops, which is counted,
 * instead of reading and freeing whatever the heap happens to hold there.
 * malloc() is given the same guard because a compiler may turn
 * realloc(NULL, size) into malloc(size).
 */
static char poison;
static void *const guard[] = { &poison, NULL };
static bool armed;
static unsigned calls, fail_at, bad_frees;

void *__real_malloc(size_t size);
void *__wrap_malloc(size_t size);
void *__real_realloc(void *ptr, size_t size);
void *__wrap_realloc(void *ptr, size_t size);
void __real_free(void *ptr);
void __wrap_free(void *ptr);

static void *add_guard(char *p, size_t size)
{
	assert(p);
	memcpy(p + size, guard, sizeof(guard));
	return p;
}

void *__wrap_malloc(size_t size)
{
	if (!armed)
		return __real_malloc(size);
	return add_guard(__real_malloc(size + sizeof(guard)), size);
}

void *__wrap_realloc(void *ptr, size_t size)
{
	if (!armed)
		return __real_realloc(ptr, size);
	if (++calls == fail_at) {
		errno = ENOMEM;
		return NULL;
	}
	return add_guard(__real_realloc(ptr, size + sizeof(guard)), size);
}

void __wrap_free(void *ptr)
{
	if (ptr == &poison) {
		bad_frees++;
		return;
	}
	__real_free(ptr);
}

int main(void)
{
	/* does not exist: nothing is run once the arguments are split */
	char path[] = "/nonexistent/load_policy";
	char args[] = "-a \"b c\" 'd e' \\f $@ $< $g h";
	external_prog_t prog = { .path = path, .args = args };
	semanage_conf_t conf = { .load_policy = &prog };
	semanage_handle_t sh = { .conf = &conf };
	unsigned failures = 0;
	int r;

	/* fail each realloc() made while splitting the arguments in turn */
	armed = true;
	for (fail_at = 1;; fail_at++) {
		calls = 0;
		r = semanage_reload_policy(&sh);
		if (calls < fail_at)
			break;
		assert(r == -1);
		assert(bad_frees == 0);
		failures++;
	}
	armed = false;

	/* nothing failed in the last round: execve() of the helper did */
	assert(r == EXIT_FAILURE);
	assert(bad_frees == 0);
	assert(failures > strlen(args) / 2);
	printf("Argument vector allocation failures: %u cases passed.\n",
	       failures);
	return 0;
}
