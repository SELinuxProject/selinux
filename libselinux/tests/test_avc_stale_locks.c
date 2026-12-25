/*
 * The AVC locks are released when avc_open()/avc_init() fails and when
 * avc_destroy() is called. A policy load seen through the status page still
 * reaches avc_ss_reset() afterwards; it must not use the released locks.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <selinux/avc.h>
#include <selinux/selinux.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define MAX_TRACKED 8

/* struct selinux_status_t as exported by the kernel */
static struct {
	uint32_t version;
	uint32_t sequence;
	uint32_t enforcing;
	uint32_t policyload;
	uint32_t deny_unknown;
} status = { 1, 2, 1, 1, 1 };

static char mnt[] = "/tmp/selinux-avc-stale-locks-XXXXXX";
static char path[sizeof(mnt) + 16];
static int status_fd = -1;

static pthread_mutex_t *destroyed[MAX_TRACKED];
static unsigned mutex_destroys, stale_mutex_locks;
static unsigned malloc_calls, malloc_fail_at;

static struct token {
	bool live;
} tokens[MAX_TRACKED];
static unsigned ntokens, token_gets, token_frees, stale_token_gets;

void *__real_malloc(size_t size);
int __real_pthread_mutex_init(pthread_mutex_t *m,
			      const pthread_mutexattr_t *attr);
int __real_pthread_mutex_destroy(pthread_mutex_t *m);
int __real_pthread_mutex_lock(pthread_mutex_t *m);

void *__wrap_malloc(size_t size);
int __wrap_pthread_mutex_init(pthread_mutex_t *m,
			      const pthread_mutexattr_t *attr);
int __wrap_pthread_mutex_destroy(pthread_mutex_t *m);
int __wrap_pthread_mutex_lock(pthread_mutex_t *m);

void *__wrap_malloc(size_t size)
{
	if (malloc_fail_at && ++malloc_calls == malloc_fail_at) {
		errno = ENOMEM;
		return NULL;
	}
	return __real_malloc(size);
}

int __wrap_pthread_mutex_init(pthread_mutex_t *m,
			      const pthread_mutexattr_t *attr)
{
	for (unsigned i = 0; i < MAX_TRACKED; i++) {
		if (destroyed[i] == m)
			destroyed[i] = NULL;
	}
	return __real_pthread_mutex_init(m, attr);
}

int __wrap_pthread_mutex_destroy(pthread_mutex_t *m)
{
	unsigned i;

	for (i = 0; i < MAX_TRACKED && destroyed[i]; i++) {
	}
	assert(i < MAX_TRACKED);
	destroyed[i] = m;
	mutex_destroys++;
	return __real_pthread_mutex_destroy(m);
}

/* Record, rather than perform, an attempt to lock a destroyed mutex. */
int __wrap_pthread_mutex_lock(pthread_mutex_t *m)
{
	for (unsigned i = 0; i < MAX_TRACKED; i++) {
		if (destroyed[i] == m) {
			stale_mutex_locks++;
			return EINVAL;
		}
	}
	return __real_pthread_mutex_lock(m);
}

static void *token_alloc(void)
{
	assert(ntokens < MAX_TRACKED);
	tokens[ntokens].live = true;
	return &tokens[ntokens++];
}

static void token_get(void *p)
{
	struct token *t = p;

	if (!t || !t->live)
		stale_token_gets++;
	token_gets++;
}

static void token_release(void *p)
{
	(void)p;
}

static void token_free(void *p)
{
	struct token *t = p;

	assert(t && t->live);
	t->live = false;
	token_frees++;
}

static int quiet_log(int type, const char *fmt, ...)
{
	(void)type;
	(void)fmt;
	return 0;
}

/* With no enforce file security_getenforce() fails, and so does avc_open(). */
static void set_enforce_file(bool present)
{
	int fd;

	snprintf(path, sizeof(path), "%s/enforce", mnt);
	if (!present) {
		assert(unlink(path) == 0 || errno == ENOENT);
		return;
	}
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	assert(fd >= 0);
	assert(write(fd, "1", 1) == 1);
	close(fd);
}

static void write_status(void)
{
	assert(pwrite(status_fd, &status, sizeof(status), 0) ==
	       (ssize_t)sizeof(status));
}

/* What the kernel does to the status page on a policy load. */
static void policy_load(void)
{
	status.sequence += 2;
	status.policyload++;
	write_status();
}

/* (Re)attach to the status page; the first update only records its state. */
static void open_status(void)
{
	assert(selinux_status_open(0) == 0);
	assert(selinux_status_updated() == 0);
}

/* A policy load must be processed without touching a released lock. */
static void check_policy_load(void)
{
	policy_load();
	assert(selinux_status_updated() == 1);
	assert(stale_mutex_locks == 0);
	assert(stale_token_gets == 0);
}

/*
 * avc_av_stats() takes the AVC lock without requiring a running AVC; after a
 * failed avc_open() the cache is empty and only the lock can be stale.
 */
static void check_av_stats(void)
{
	avc_av_stats();
	assert(stale_mutex_locks == 0);
}

int main(void)
{
	struct avc_lock_callback lock_cb = { token_alloc, token_get,
					     token_release, token_free };
	union selinux_callback cb = { .func_log = quiet_log };
	long pagesize = sysconf(_SC_PAGESIZE);

	selinux_set_callback(SELINUX_CB_LOG, cb);

	/* a directory that answers like selinuxfs */
	assert(pagesize > 0);
	assert(mkdtemp(mnt));
	snprintf(path, sizeof(path), "%s/status", mnt);
	status_fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	assert(status_fd >= 0);
	assert(ftruncate(status_fd, pagesize) == 0);
	write_status();
	/* not the selinuxfs of the host, if it has one */
	fini_selinuxmnt();
	set_selinuxmnt(mnt);
	open_status();

	/* default pthread locks: the second lock cannot be allocated */
	set_enforce_file(true);
	malloc_fail_at = 2;
	errno = 0;
	assert(avc_open(NULL, 0) == -1 && errno == ENOMEM);
	malloc_fail_at = 0;
	assert(mutex_destroys == 1);
	check_policy_load();
	check_av_stats();

	/* default pthread locks: avc_open() fails after both were allocated */
	set_enforce_file(false);
	assert(avc_open(NULL, 0) == -1);
	assert(mutex_destroys == 3);
	check_policy_load();
	check_av_stats();

	/* default pthread locks: avc_destroy() */
	set_enforce_file(true);
	assert(avc_open(NULL, 0) == 0);
	check_policy_load();
	avc_destroy();
	assert(mutex_destroys == 5);
	open_status();
	check_policy_load();

	/* application lock callbacks: avc_init() fails */
	set_enforce_file(false);
	assert(avc_init("test", NULL, NULL, NULL, &lock_cb) == -1);
	assert(ntokens == 2 && token_frees == 2);
	check_policy_load();

	/* application lock callbacks: avc_destroy() */
	set_enforce_file(true);
	assert(avc_init("test", NULL, NULL, NULL, &lock_cb) == 0);
	token_gets = 0;
	check_policy_load();
	assert(token_gets);
	avc_destroy();
	assert(ntokens == 4 && token_frees == 4);
	open_status();
	check_policy_load();

	selinux_status_close();
	close(status_fd);
	set_enforce_file(false);
	snprintf(path, sizeof(path), "%s/status", mnt);
	assert(unlink(path) == 0);
	assert(rmdir(mnt) == 0);
	puts("AVC stale locks: policy loads after failed open and destroy passed");
	return 0;
}
