/*
 * libselinux refers to the pthread functions weakly, so a static program can
 * have pthread_mutex_lock() linked in while pthread_mutex_init() is absent.
 * Reproduce that with --wrap=pthread_mutex_init and no wrapper definition.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <selinux/avc.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#pragma weak pthread_mutex_init

#define STALE_BYTE 0xa5

static unsigned locks, visited;

void *__real_malloc(size_t size);
int __real_pthread_mutex_lock(pthread_mutex_t *m);

void *__wrap_malloc(size_t size);
int __wrap_pthread_mutex_lock(pthread_mutex_t *m);
int __wrap_security_getenforce(void);
int __wrap_selinux_status_open(int fallback);
void __wrap_selinux_status_close(void);
int __wrap_getfilecon_raw(const char *path, char **context);
int __wrap_lgetfilecon_raw(const char *path, char **context);

/* Never return zeroed memory: fill each allocation with a known pattern. */
void *__wrap_malloc(size_t size)
{
	void *p = __real_malloc(size);

	if (p)
		memset(p, STALE_BYTE, size);
	return p;
}

int __wrap_pthread_mutex_lock(pthread_mutex_t *m)
{
	unsigned char stale[sizeof(*m)];

	memset(stale, STALE_BYTE, sizeof(stale));
	assert(memcmp(m, stale, sizeof(stale)) != 0);
	assert(__real_pthread_mutex_lock(m) == 0);
	locks++;
	return 0;
}

int __wrap_security_getenforce(void)
{
	return 1;
}

int __wrap_selinux_status_open(int fallback)
{
	(void)fallback;
	return 0;
}

void __wrap_selinux_status_close(void)
{
}

int __wrap_getfilecon_raw(const char *path, char **context)
{
	(void)path;
	visited++;
	*context = NULL;
	errno = ENODATA;
	return -1;
}

int __wrap_lgetfilecon_raw(const char *path, char **context)
{
	return __wrap_getfilecon_raw(path, context);
}

static int quiet_log(int type, const char *fmt, ...)
{
	(void)type;
	(void)fmt;
	return 0;
}

/* The AVC's own locks have to be usable by the time they are first taken. */
static void check_avc(void)
{
	security_id_t sid;

	assert(avc_open(NULL, 0) == 0);
	locks = 0;
	assert(avc_context_to_sid_raw("system_u:object_r:test_t:s0", &sid) ==
	       0);
	assert(locks == 1);
	/* this goes through avc_log_lock too */
	avc_sid_stats();
	assert(locks >= 3);
	avc_destroy();
}

/* Asking for two threads has to degrade to a single-threaded relabel. */
static void check_restorecon(void)
{
	char root[] = "/tmp/selinux-mutex-init-XXXXXX";
	char fc[sizeof(root) + 3];
	struct selinux_opt options[] = { { SELABEL_OPT_PATH, fc } };
	unsigned int flags = SELINUX_RESTORECON_RECURSE |
			     SELINUX_RESTORECON_IGNORE_MOUNTS |
			     SELINUX_RESTORECON_NOCHANGE;
	struct selabel_handle *handle;
	FILE *fp;

	assert(mkdtemp(root));
	snprintf(fc, sizeof(fc), "%s.fc", root);
	fp = fopen(fc, "w");
	assert(fp);
	assert(fprintf(fp, "%s(/.*)? system_u:object_r:test_t:s0\n", root) > 0);
	assert(fclose(fp) == 0);
	handle = selabel_open(SELABEL_CTX_FILE, options, 1);
	assert(handle);
	selinux_restorecon_set_sehandle(handle);
	assert(selinux_restorecon_parallel(root, flags, 2) == 0);
	assert(visited == 1);
	selinux_restorecon_set_sehandle(NULL);
	assert(unlink(fc) == 0);
	assert(rmdir(root) == 0);
}

int main(void)
{
	union selinux_callback cb = { .func_log = quiet_log };

	assert(pthread_mutex_init == NULL);
	selinux_set_callback(SELINUX_CB_LOG, cb);
	alarm(15);
	check_avc();
	check_restorecon();
	puts("Missing pthread_mutex_init: AVC and restorecon passed");
	return 0;
}
