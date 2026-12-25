/*
 * As long as avc_netlink_acquire_fd() has not been called, avc_has_perm()
 * follows the kernel through the status page. From that call on the
 * application does it, with the events it reads from a netlink socket. The
 * socket is silent about every event older than itself, and such an event
 * must survive the change from the one channel to the other.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#include <selinux/selinux.h>
#include <selinux/avc.h>

/* the policy of this test has one class with one permission */
#define TCLASS 1
#define PERM 1U

/* The state that the kernel enforces. */
static int kernel_enforcing;
static access_vector_t kernel_allows;
static uint32_t kernel_seqno = 1;

/* The state that the kernel shows, laid out as struct selinux_status_t. */
static struct {
	uint32_t version;
	uint32_t sequence;
	uint32_t enforcing;
	uint32_t policyload;
	uint32_t deny_unknown;
} page = { .version = 1 };

static char selinuxfs[] = "/tmp/selinux-avc-netlink-handover-XXXXXX";
static char path[sizeof(selinuxfs) + sizeof("/enforce")];
static int page_fd = -1;

static security_id_t subject, object;
static unsigned queries, mode_reports, policy_reports, resets;
static int mode_reported = -1, policy_reported = -1;
static int denied_in_callback = -1;
static bool avc_started;

int __real_socket(int family, int type, int protocol);
int __real_bind(int sock, const struct sockaddr *name, socklen_t namelen);

int __wrap_socket(int family, int type, int protocol);
int __wrap_bind(int sock, const struct sockaddr *name, socklen_t namelen);
int __wrap_security_compute_av_flags_raw(const char *scon, const char *tcon,
					 security_class_t tclass,
					 access_vector_t requested,
					 struct av_decision *avd);

/*
 * Stand in for NETLINK_SELINUX with a datagram socket that stays empty:
 * every event of this test precedes the socket.
 */
int __wrap_socket(int family, int type, int protocol)
{
	if (family != AF_NETLINK)
		return __real_socket(family, type, protocol);
	return __real_socket(AF_UNIX, SOCK_DGRAM | (type & SOCK_CLOEXEC), 0);
}

int __wrap_bind(int sock, const struct sockaddr *name, socklen_t namelen)
{
	if (name->sa_family != AF_NETLINK)
		return __real_bind(sock, name, namelen);
	return 0;
}

/* An access query gets the answer of the policy enforced right now. */
int __wrap_security_compute_av_flags_raw(const char *scon, const char *tcon,
					 security_class_t tclass,
					 access_vector_t requested,
					 struct av_decision *avd)
{
	(void)scon;
	(void)tcon;
	(void)requested;
	assert(tclass == TCLASS);

	queries++;
	avd->allowed = kernel_allows;
	avd->decided = ~0U;
	avd->auditallow = 0;
	avd->auditdeny = ~0U;
	avd->seqno = kernel_seqno;
	avd->flags = 0;
	return 0;
}

static bool denied(void)
{
	struct av_decision avd;

	errno = 0;
	if (!avc_has_perm_noaudit(subject, object, TCLASS, PERM, NULL, &avd))
		return false;
	assert(errno == EACCES);
	return true;
}

static int mode_changed(int enforcing)
{
	mode_reports++;
	mode_reported = enforcing;
	/* the callback may use the AVC, which is in the new mode by now */
	if (avc_started)
		denied_in_callback = denied();
	return 0;
}

static int policy_loaded(int seqno)
{
	policy_reports++;
	policy_reported = seqno;
	return 0;
}

/* A flush of the cache: an event justifies it, the call by itself not. */
static int cache_reset(uint32_t event, security_id_t ssid, security_id_t tsid,
		       security_class_t tclass, access_vector_t perms,
		       access_vector_t *out_retained)
{
	(void)ssid;
	(void)tsid;
	(void)tclass;
	(void)perms;
	(void)out_retained;
	assert(event == AVC_CALLBACK_RESET);
	resets++;
	return 0;
}

/* The library has no reason to log an error anywhere in this test. */
static int __attribute__((format(printf, 2, 3)))
log_no_error(int type, const char *fmt, ...)
{
	(void)fmt;
	assert(type != SELINUX_ERROR);
	return 0;
}

static const char *selinuxfs_file(const char *name)
{
	snprintf(path, sizeof(path), "%s/%s", selinuxfs, name);
	return path;
}

/* What the kernel does last for each event. */
static void update_page(void)
{
	page.sequence += 2;
	page.enforcing = kernel_enforcing;
	page.policyload = kernel_seqno;
	assert(pwrite(page_fd, &page, sizeof(page), 0) ==
	       (ssize_t)sizeof(page));
}

static void switch_mode(int enforcing)
{
	const char *name = selinuxfs_file("enforce");
	int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);

	assert(fd >= 0);
	assert(write(fd, enforcing ? "1" : "0", 1) == 1);
	assert(close(fd) == 0);
	kernel_enforcing = enforcing;
	update_page();
}

static void load_policy(access_vector_t allows)
{
	kernel_allows = allows;
	kernel_seqno++;
	update_page();
}

/* Set up an AVC whose cache holds one grant of the permission. */
static void start(int enforcing, const struct selinux_opt *opt)
{
	switch_mode(enforcing);
	load_policy(enforcing ? PERM : 0);

	assert(avc_open(opt, opt ? 1 : 0) == 0);
	avc_started = true;
	assert(avc_context_to_sid_raw("u:r:subject_t", &subject) == 0);
	assert(avc_context_to_sid_raw("u:r:object_t", &object) == 0);
	assert(!denied());
	assert(avc_add_callback(cache_reset, AVC_CALLBACK_RESET, SECSID_WILD,
				SECSID_WILD, 0, 0) == 0);

	mode_reports = policy_reports = resets = 0;
	mode_reported = policy_reported = denied_in_callback = -1;
}

static void stop(void)
{
	avc_netlink_release_fd();
	avc_netlink_close();
	avc_destroy();
	avc_started = false;
}

int main(void)
{
	struct selinux_opt keep_permissive = { AVC_OPT_SETENFORCE, NULL };
	union selinux_callback cb;
	long pagesize = sysconf(_SC_PAGESIZE);
	const char *name;
	unsigned before;
	int fd;

	/* turn a deadlock into a failure */
	alarm(30);

	cb.func_policyload = policy_loaded;
	selinux_set_callback(SELINUX_CB_POLICYLOAD, cb);
	cb.func_setenforce = mode_changed;
	selinux_set_callback(SELINUX_CB_SETENFORCE, cb);
	cb.func_log = log_no_error;
	selinux_set_callback(SELINUX_CB_LOG, cb);

	/* a private selinuxfs: just the two files that the library reads */
	assert(pagesize > 0);
	assert(mkdtemp(selinuxfs));
	name = selinuxfs_file("status");
	page_fd = open(name, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	assert(page_fd >= 0);
	assert(ftruncate(page_fd, pagesize) == 0);
	/* not the selinuxfs of the host, if it has one */
	fini_selinuxmnt();
	set_selinuxmnt(selinuxfs);

	/* without an event there is no report and the cache survives */
	start(1, NULL);
	assert(avc_netlink_acquire_fd() >= 0);
	assert(mode_reports == 0 && policy_reports == 0 && resets == 0);
	before = queries;
	assert(!denied());
	assert(queries == before);
	stop();

	/* setenforce 1 comes first, then the call that opens the socket */
	start(0, NULL);
	switch_mode(1);
	fd = avc_netlink_acquire_fd();
	assert(fd >= 0);
	assert(mode_reports == 1 && mode_reported == 1);
	assert(denied_in_callback == 1);
	assert(denied());

	/* calling again yields the same socket and repeats none of it */
	before = queries;
	assert(avc_netlink_acquire_fd() == fd);
	assert(denied());
	assert(queries == before);
	assert(mode_reports == 1 && policy_reports == 0 && resets == 1);
	stop();

	/* a policy load revokes the permission first, then the call */
	start(1, NULL);
	load_policy(0);
	assert(avc_netlink_acquire_fd() >= 0);
	assert(policy_reports == 1 && policy_reported == (int)kernel_seqno);
	assert(mode_reports == 0 && resets == 1);
	assert(denied());
	stop();

	/* the application opens the socket itself, when the event is past */
	start(0, NULL);
	switch_mode(1);
	assert(avc_netlink_open(0) == 0);
	assert(avc_netlink_acquire_fd() >= 0);
	assert(mode_reports == 1 && mode_reported == 1);
	assert(denied());
	stop();

	/* a first socket is closed before the event, a second one follows */
	start(0, NULL);
	assert(avc_netlink_acquire_fd() >= 0);
	avc_netlink_close();
	switch_mode(1);
	assert(avc_netlink_acquire_fd() >= 0);
	assert(mode_reports == 1 && mode_reported == 1);
	assert(denied());
	stop();

	/* likewise, with the second socket opened by the application */
	start(0, NULL);
	assert(avc_netlink_acquire_fd() >= 0);
	avc_netlink_close();
	switch_mode(1);
	assert(avc_netlink_open(0) == 0);
	assert(avc_netlink_acquire_fd() >= 0);
	assert(mode_reports == 1 && mode_reported == 1);
	assert(denied());
	stop();

	/* a mode fixed by the application is reported but not replaced */
	start(0, &keep_permissive);
	switch_mode(1);
	assert(avc_netlink_acquire_fd() >= 0);
	assert(mode_reports == 1 && mode_reported == 1 && resets == 0);
	assert(!denied());
	stop();

	/* without an AVC the status page is left for the application */
	switch_mode(0);
	assert(selinux_status_open(0) == 0);
	switch_mode(1);
	assert(avc_netlink_acquire_fd() >= 0);
	assert(selinux_status_updated() == 1);
	avc_netlink_release_fd();
	avc_netlink_close();
	selinux_status_close();

	close(page_fd);
	assert(unlink(selinuxfs_file("enforce")) == 0);
	assert(unlink(selinuxfs_file("status")) == 0);
	assert(rmdir(selinuxfs) == 0);
	puts("AVC netlink handover: events before the socket passed");
	return 0;
}
