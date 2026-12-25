/*
 * Once the netlink receive queue is full the kernel discards notifications;
 * it says so with a single ENOBUFS and discards until the queue is read empty.
 * Enforcing mode, AVC and policy load count have to follow the kernel anyway.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <selinux/avc.h>
#include <selinux/selinux.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/netlink.h>

#include "selinux_netlink.h"

#define QUEUE_LEN 4

/* state of the imitated kernel */
static int enforcing = 1;
static uint32_t seqno = 1;
static access_vector_t allowed;
static bool getenforce_fails;

/* receive queue of the imitated netlink socket */
static struct {
	struct nlmsghdr hdr;
	uint32_t val;
} queue[QUEUE_LEN];
static unsigned queued;
static bool congested, overrun;

/* called a single time, right after the next message left the queue */
static void (*on_dequeue)(void);
/* called while avc_netlink_loop() blocks; returning false stops the loop */
static bool (*on_wait)(void);

static security_id_t sid;

int __wrap_socket(int domain, int type, int protocol);
int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len);
int __wrap_poll(struct pollfd *fds, nfds_t nfds, int timeout);
int __wrap___poll_chk(struct pollfd *fds, nfds_t nfds, int timeout,
		      size_t size);
ssize_t __wrap_recvfrom(int fd, void *buf, size_t len, int flags,
			struct sockaddr *from, socklen_t *fromlen);
ssize_t __wrap___recvfrom_chk(int fd, void *buf, size_t len, size_t size,
			      int flags, struct sockaddr *from,
			      socklen_t *fromlen);
ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags);
int __wrap_security_getenforce(void);
int __wrap_security_compute_av_flags_raw(const char *scon, const char *tcon,
					 security_class_t tclass,
					 access_vector_t requested,
					 struct av_decision *avd);

static void drop(void)
{
	if (!congested)
		overrun = true;
	congested = true;
}

static void notify(uint16_t type, uint32_t val)
{
	if (congested || queued == QUEUE_LEN) {
		drop();
		return;
	}
	memset(&queue[queued], 0, sizeof(queue[0]));
	queue[queued].hdr.nlmsg_len = NLMSG_LENGTH(sizeof(val));
	queue[queued].hdr.nlmsg_type = type;
	queue[queued].val = val;
	queued++;
}

static void setenforce(int val)
{
	enforcing = val;
	notify(SELNL_MSG_SETENFORCE, val);
}

static void setenforce_1(void)
{
	setenforce(1);
}

static void load_policy(unsigned times)
{
	while (times--)
		notify(SELNL_MSG_POLICYLOAD, ++seqno);
}

int __wrap_socket(int domain, int type, int protocol)
{
	(void)type;
	assert(domain == PF_NETLINK && protocol == NETLINK_SELINUX);
	return open("/dev/null", O_RDONLY | O_CLOEXEC);
}

int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
	(void)fd;
	(void)addr;
	(void)len;
	return 0;
}

int __wrap_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
	assert(nfds == 1);
	while (!queued && !overrun) {
		if (timeout == 0)
			return 0;
		if (!on_wait()) {
			errno = EIO;
			return -1;
		}
	}
	fds->revents = (queued ? POLLIN : 0) | (overrun ? POLLERR : 0);
	return 1;
}

int __wrap___poll_chk(struct pollfd *fds, nfds_t nfds, int timeout, size_t size)
{
	(void)size;
	return __wrap_poll(fds, nfds, timeout);
}

ssize_t __wrap_recvfrom(int fd, void *buf, size_t len, int flags,
			struct sockaddr *from, socklen_t *fromlen)
{
	void (*hook)(void) = on_dequeue;
	ssize_t rc = -1;

	(void)fd;
	(void)flags;
	if (overrun) {
		overrun = false;
		errno = ENOBUFS;
	} else if (!queued) {
		errno = EAGAIN;
	} else {
		rc = len < sizeof(queue[0]) ? len : sizeof(queue[0]);
		if (rc)
			memcpy(buf, &queue[0], rc);
		if (from) {
			*fromlen = sizeof(struct sockaddr_nl);
			memset(from, 0, *fromlen);
		}
		memmove(&queue[0], &queue[1], --queued * sizeof(queue[0]));
		on_dequeue = NULL;
		if (hook)
			hook();
	}
	if (!queued)
		congested = false;
	return rc;
}

ssize_t __wrap___recvfrom_chk(int fd, void *buf, size_t len, size_t size,
			      int flags, struct sockaddr *from,
			      socklen_t *fromlen)
{
	(void)size;
	return __wrap_recvfrom(fd, buf, len, flags, from, fromlen);
}

ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags)
{
	return __wrap_recvfrom(fd, buf, len, flags, NULL, NULL);
}

int __wrap_security_getenforce(void)
{
	if (!getenforce_fails)
		return enforcing;
	errno = EMFILE;
	return -1;
}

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
	avd->allowed = allowed;
	avd->decided = ~0U;
	avd->seqno = seqno;
	return 0;
}

static int quiet_log(int type, const char *fmt, ...)
{
	(void)type;
	(void)fmt;
	return 0;
}

static bool has_perm(void)
{
	int rc = avc_has_perm_noaudit(sid, sid, 1, 1, NULL, NULL);

	assert(rc == 0 || errno == EACCES);
	return rc == 0;
}

static bool loop_step(void)
{
	static unsigned step;

	switch (step++) {
	case 0:
		setenforce(0);
		load_policy(QUEUE_LEN);
		setenforce(1);
		return true;
	case 1:
		assert(!has_perm());
		/* the loop has to be alive to see this one */
		setenforce(0);
		return true;
	default:
		assert(step == 3 && has_perm());
		return false;
	}
}

int main(void)
{
	union selinux_callback cb = { .func_log = quiet_log };
	struct av_decision avd;
	int policyload;

	selinux_set_callback(SELINUX_CB_LOG, cb);

	/* without a status page the library falls back to netlink */
	set_selinuxmnt("/dev/null");
	assert(selinux_status_open(1) == 1);
	assert(avc_open(NULL, 0) >= 0);
	assert(avc_context_to_sid_raw("u:r:t:s0", &sid) == 0);
	assert(!has_perm());

	/* control: nothing is lost when the queue is large enough */
	setenforce(0);
	load_policy(QUEUE_LEN - 2);
	setenforce(1);
	assert(selinux_status_getenforce() == 1);
	assert(selinux_status_policyload() == (int)seqno);

	/* "setenforce 0" stays queued while "setenforce 1" is dropped */
	setenforce(0);
	load_policy(QUEUE_LEN);
	setenforce(1);
	assert(!has_perm());
	assert(!has_perm());
	assert(selinux_status_getenforce() == 1);
	assert(selinux_status_updated() == 0);

	/* starting out permissive, then the opposite direction */
	setenforce(0);
	assert(has_perm());
	load_policy(QUEUE_LEN);
	setenforce(1);
	assert(selinux_status_updated() == 1);
	assert(selinux_status_getenforce() == 1);
	assert(!has_perm());
	load_policy(QUEUE_LEN);
	setenforce(0);
	assert(selinux_status_getenforce() == 0);
	assert(has_perm());

	/* dropped during the drain, for which no further ENOBUFS is raised */
	load_policy(QUEUE_LEN + 1);
	on_dequeue = setenforce_1;
	assert(selinux_status_getenforce() == 1);
	assert(!on_dequeue && !has_perm());

	/* dropped with an empty queue: no memory for the message itself */
	setenforce(0);
	assert(has_perm());
	enforcing = 1;
	drop();
	assert(!has_perm());

	/* a single policy load, and it is dropped: no stale decision stays */
	allowed = 1;
	load_policy(1);
	assert(has_perm());
	policyload = selinux_status_policyload();
	for (unsigned i = 1; i <= QUEUE_LEN; i++)
		setenforce(i & 1);
	allowed = 0;
	load_policy(1);
	assert(selinux_status_policyload() != policyload);
	assert(avc_has_perm_noaudit(sid, sid, 1, 1, NULL, &avd) == 0);
	assert(avd.allowed == 0);
	setenforce(1);

	/* an overrun without a dropped load must not hide the following one */
	load_policy(1);
	assert(!has_perm());
	drop();
	policyload = selinux_status_policyload();
	assert(!has_perm());
	load_policy(1);
	assert(selinux_status_policyload() != policyload);

	/* one overrun directly after another */
	load_policy(QUEUE_LEN + 1);
	policyload = selinux_status_policyload();
	load_policy(QUEUE_LEN + 1);
	assert(selinux_status_policyload() != policyload);

	/* reading the mode back fails: fall back to enforcing, stay usable */
	setenforce(0);
	assert(has_perm());
	load_policy(QUEUE_LEN);
	setenforce(1);
	getenforce_fails = true;
	assert(!has_perm());
	assert(selinux_status_getenforce() == 1);
	setenforce(0);
	assert(selinux_status_getenforce() == 0);
	setenforce(1);
	assert(selinux_status_getenforce() == 1);
	getenforce_fails = false;

	/* the socket is handed to the application, which polls it itself */
	assert(avc_netlink_acquire_fd() >= 0);
	setenforce(0);
	load_policy(QUEUE_LEN);
	setenforce(1);
	assert(avc_netlink_check_nb() == 0);
	assert(!queued && !has_perm());

	on_wait = loop_step;
	avc_netlink_loop();
	assert(enforcing == 0);

	avc_destroy();
	puts("netlink overrun: state resynchronized after lost notifications");
	return 0;
}
