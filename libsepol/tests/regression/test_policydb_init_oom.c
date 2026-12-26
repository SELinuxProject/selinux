#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#include <sepol/policydb.h>

enum { REPORTED, NOT_REPORTED, NOTHING_FAILED };

/* volatile, or an LTO build caches these across the malloc() calls */
static volatile unsigned int calls, fail_at;

void *__real_malloc(size_t size);
void *__real_calloc(size_t nmemb, size_t size);

void *__wrap_malloc(size_t size);
void *__wrap_calloc(size_t nmemb, size_t size);

void *__wrap_malloc(size_t size)
{
	if (++calls == fail_at) {
		errno = ENOMEM;
		return NULL;
	}
	return __real_malloc(size);
}

void *__wrap_calloc(size_t nmemb, size_t size)
{
	if (++calls == fail_at) {
		errno = ENOMEM;
		return NULL;
	}
	return __real_calloc(nmemb, size);
}

static int create_policydb(void)
{
	sepol_policydb_t *p;
	int rc;

	calls = 0;
	rc = sepol_policydb_create(&p);
	if (calls < fail_at) {
		assert(rc == 0);
		sepol_policydb_free(p);
		return NOTHING_FAILED;
	}
	return rc < 0 && !p ? REPORTED : NOT_REPORTED;
}

int main(void)
{
	int status;
	pid_t pid;

	/* Each allocation is failed in a child of its own, which leaves
	 * through _exit() so that memory the error paths keep is not taken
	 * for a leak by a sanitizer. */
	do {
		fail_at++;
		pid = fork();
		assert(pid >= 0);
		if (pid == 0)
			_exit(create_policydb());
		assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
	} while (WEXITSTATUS(status) == REPORTED);

	if (WEXITSTATUS(status) != NOTHING_FAILED) {
		fprintf(stderr, "failure of allocation %u was not reported\n",
			fail_at);
		return 1;
	}
	assert(fail_at > 1);
	printf("policydb init: %u allocation failures reported\n", fail_at - 1);
	return 0;
}
