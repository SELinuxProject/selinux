/*
 * avc_open() asks the kernel for the enforcing mode and stores the answer
 * afterwards. If another thread handles a setenforce event in between, seen
 * on the status page or over netlink, the older answer must not replace it.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <selinux/avc.h>
#include <selinux/selinux.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "avc_internal.h"

/* struct selinux_status_t as exported by the kernel */
static struct {
	uint32_t version;
	uint32_t sequence;
	uint32_t enforcing;
	uint32_t policyload;
	uint32_t deny_unknown;
} status = { 1, 2, 0, 1, 1 };

static char mnt[] = "/tmp/selinux-avc-open-setenforce-XXXXXX";
static char path[sizeof(mnt) + 16];
static int status_fd = -1;

/* the part of the other thread, run while avc_open() reads the mode */
static void (*meanwhile)(void);
static unsigned callbacks;

int __wrap_security_getenforce(void);
int __wrap_security_compute_av_flags_raw(const char *scon, const char *tcon,
					 security_class_t tclass,
					 access_vector_t requested,
					 struct av_decision *avd);

/* Update the status page the way the kernel does on setenforce. */
static void setenforce(uint32_t enforcing)
{
	status.sequence += 2;
	status.enforcing = enforcing;
	assert(pwrite(status_fd, &status, sizeof(status), 0) ==
	       (ssize_t)sizeof(status));
}

/* The mode is read, then it changes, and only then is the old one returned. */
int __wrap_security_getenforce(void)
{
	int enforcing = status.enforcing;

	if (meanwhile) {
		setenforce(!enforcing);
		meanwhile();
	}
	return enforcing;
}

/* Every permission is decided and none is allowed. */
int __wrap_security_compute_av_flags_raw(const char *scon, const char *tcon,
					 security_class_t tclass,
					 access_vector_t requested,
					 struct av_decision *avd)
{
	(void)scon;
	(void)tcon;
	(void)tclass;
	(void)requested;
	memset(avd, 0, sizeof(*avd));
	avd->decided = ~0U;
	return 0;
}

static void do_nothing(void)
{
}

static void poll_status_page(void)
{
	assert(selinux_status_updated() == 1);
}

/* As avc_netlink_check_nb() handles a SELNL_MSG_SETENFORCE message. */
static void drain_netlink(void)
{
	assert(avc_process_setenforce(status.enforcing) == 0);
}

static int setenforce_cb(int enforcing)
{
	assert(enforcing == (int)status.enforcing);
	callbacks++;
	return 0;
}

static int quiet_log(int type, const char *fmt, ...)
{
	(void)type;
	(void)fmt;
	return 0;
}

static void check_mode(void)
{
	security_id_t sid;
	int rc;

	assert(avc_context_to_sid_raw("u:r:t:s0", &sid) == 0);
	errno = 0;
	rc = avc_has_perm_noaudit(sid, sid, 1, 1, NULL, NULL);
	if (status.enforcing)
		assert(rc == -1 && errno == EACCES);
	else
		assert(rc == 0);
}

/*
 * Open the AVC while the system is in mode `from' and avc_enforcing still
 * holds `stale', its initializer or what an earlier AVC left there.
 */
static void check_open(int from, int stale, void (*action)(void))
{
	setenforce(from);
	avc_enforcing = stale;
	callbacks = 0;

	/* an application maps the status page before starting its threads */
	assert(selinux_status_open(0) == 0);

	meanwhile = action;
	assert(avc_open(NULL, 0) == 0);
	meanwhile = NULL;

	check_mode();
	assert(callbacks == (action ? 1 : 0));

	avc_destroy();
}

int main(void)
{
	union selinux_callback cb = { .func_log = quiet_log };
	long pagesize = sysconf(_SC_PAGESIZE);

	selinux_set_callback(SELINUX_CB_LOG, cb);
	cb.func_setenforce = setenforce_cb;
	selinux_set_callback(SELINUX_CB_SETENFORCE, cb);

	/* a plain directory with a status file stands in for selinuxfs */
	assert(pagesize > 0);
	assert(mkdtemp(mnt));
	snprintf(path, sizeof(path), "%s/status", mnt);
	status_fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	assert(status_fd >= 0);
	assert(ftruncate(status_fd, pagesize) == 0);
	set_selinuxmnt(mnt);

	for (int from = 0; from <= 1; from++) {
		for (int stale = 0; stale <= 1; stale++) {
			check_open(from, stale, NULL);
			check_open(from, stale, do_nothing);
			check_open(from, stale, poll_status_page);

			/* the state avc_netlink_acquire_fd() leaves */
			avc_app_main_loop = 1;
			check_open(from, stale, drain_netlink);
			avc_app_main_loop = 0;
		}
	}

	close(status_fd);
	assert(unlink(path) == 0);
	assert(rmdir(mnt) == 0);
	puts("AVC open setenforce: setenforce during avc_open() passed");
	return 0;
}
