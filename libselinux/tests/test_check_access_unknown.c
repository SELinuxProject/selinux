#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <ftw.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/avc.h>
#include <selinux/selinux.h>

#define SCON "user_u:user_r:user_t:s0"
#define TCON "system_u:object_r:etc_t:s0"

int __wrap_is_selinux_enabled(void);
int __wrap_getprevcon_raw(char **con);
int __wrap_avc_netlink_open(int blocking);
int __wrap_avc_netlink_check_nb(void);
int __wrap_security_compute_av_flags_raw(const char *scon, const char *tcon,
					 security_class_t tclass,
					 access_vector_t requested,
					 struct av_decision *avd);

static char root[] = "/tmp/check-access-unknown-XXXXXX";
static unsigned cases, decisions;
static uint32_t policyloads = 1;

int __wrap_is_selinux_enabled(void)
{
	return 1;
}

int __wrap_getprevcon_raw(char **con)
{
	*con = strdup(SCON);
	return *con ? 0 : -1;
}

/* A netlink socket on which every notification is lost. */
int __wrap_avc_netlink_open(int blocking)
{
	(void)blocking;
	return 0;
}

int __wrap_avc_netlink_check_nb(void)
{
	return 0;
}

/* The policy allows nothing. */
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
	avd->auditdeny = ~0U;
	decisions++;
	return 0;
}

static int __attribute__((format(printf, 2, 3))) quiet(int type,
						       const char *fmt, ...)
{
	(void)type;
	(void)fmt;
	return 0;
}

static void put(const char *name, const void *data, size_t len)
{
	char path[128], *slash;
	FILE *fp;

	snprintf(path, sizeof(path), "%s/%s", root, name);
	for (slash = path + strlen(root); (slash = strchr(slash + 1, '/'));) {
		*slash = '\0';
		assert(mkdir(path, 0700) == 0 || errno == EEXIST);
		*slash = '/';
	}
	/* keep the inode: the status page may be mapped */
	fp = fopen(path, access(path, F_OK) == 0 ? "r+" : "w");
	assert(fp && fwrite(data, 1, len, fp) == len && fclose(fp) == 0);
}

/* What setenforce changes: the enforce file and the status page. */
static void set_mode(int enforcing)
{
	static uint32_t sequence;
	const uint32_t page[5] = { 1, sequence += 2, (uint32_t)enforcing,
				   policyloads, 1 };

	put("enforce", enforcing ? "1" : "0", 1);
	put("status", page, sizeof(page));
}

static void set_deny_unknown(int deny)
{
	put("deny_unknown", deny ? "1" : "0", 1);
}

static void open_avc(const char *enforcing)
{
	const struct selinux_opt opt = { AVC_OPT_SETENFORCE, enforcing };

	assert(avc_open(&opt, 1) == 0);
}

/* Check an unknown class and an unknown permission of a known class. */
static void expect_unknown(int allowed)
{
	static const char *const unknown[][2] = { { "nosuchclass", "start" },
						  { "service", "nosuchperm" } };
	size_t i;

	for (i = 0; i < 2; i++) {
		errno = 0;
		assert(selinux_check_access(SCON, TCON, unknown[i][0],
					    unknown[i][1],
					    NULL) == (allowed ? 0 : -1));
		assert(allowed || errno == EINVAL);
	}
}

static void follows_system_mode(void)
{
	set_mode(1);
	expect_unknown(0);
	set_mode(0);
	expect_unknown(1);
	set_mode(1);
	expect_unknown(0);
	set_deny_unknown(0);
	expect_unknown(1);
}

/* AVC_OPT_SETENFORCE fixes the mode, whatever the system mode is. */
static void fixed_enforcing(void)
{
	set_mode(0);
	open_avc("1");
	expect_unknown(0);
	set_mode(1);
	set_mode(0);
	expect_unknown(0);
}

static void fixed_permissive(void)
{
	set_mode(1);
	open_avc(NULL);
	expect_unknown(1);
	set_mode(0);
	set_mode(1);
	expect_unknown(1);
}

/* Opening a running AVC again changes the mode only if asked to. */
static void open_again(void)
{
	set_mode(1);
	open_avc(NULL);
	assert(avc_open(NULL, 0) == 0);
	set_mode(0);
	set_mode(1);
	expect_unknown(1);
	open_avc("1");
	set_mode(0);
	expect_unknown(0);

	/* A new AVC follows the system mode again. */
	avc_destroy();
	assert(avc_open(NULL, 0) == 0);
	expect_unknown(1);
	set_mode(1);
	expect_unknown(0);
}

/* Check a known permission, which takes this many decisions in total. */
static void expect_known(int allowed, unsigned total)
{
	errno = 0;
	assert(selinux_check_access(SCON, TCON, "service", "start", NULL) ==
	       (allowed ? 0 : -1));
	assert(allowed || errno == EACCES);
	assert(decisions == total);
}

/* What permissive mode allowed is not allowed once the mode is enforcing. */
static void open_again_cached(void)
{
	set_mode(1);
	open_avc(NULL);
	expect_known(1, 1);
	expect_known(1, 1);
	/* The cache is only flushed if the mode becomes enforcing. */
	assert(avc_open(NULL, 0) == 0);
	expect_known(1, 1);
	open_avc("1");
	expect_known(0, 2);
	open_avc("1");
	expect_known(0, 2);
	open_avc(NULL);
	expect_known(1, 2);

	/* Likewise if the permissive mode was the one of the system. */
	avc_destroy();
	set_mode(0);
	assert(avc_open(NULL, 0) == 0);
	expect_known(1, 3);
	open_avc("1");
	expect_known(0, 4);
}

static int callback_error;
static unsigned callbacks;

static int reset_callback(uint32_t event, security_id_t ssid,
			  security_id_t tsid, security_class_t tclass,
			  access_vector_t perms, access_vector_t *out_retained)
{
	(void)ssid;
	(void)tsid;
	(void)tclass;
	(void)perms;
	(void)out_retained;
	assert(event == AVC_CALLBACK_RESET);
	callbacks++;
	errno = callback_error;
	return callback_error ? -1 : 0;
}

static void add_reset_callback(void)
{
	assert(avc_add_callback(reset_callback, AVC_CALLBACK_RESET, SECSID_WILD,
				SECSID_WILD, 0, 0) == 0);
}

/* Open a running AVC with nopts options, with this many callbacks in total. */
static void expect_open(const char *enforcing, unsigned nopts, int error,
			unsigned total)
{
	const struct selinux_opt opt = { AVC_OPT_SETENFORCE, enforcing };

	errno = 0;
	assert(avc_open(&opt, nopts) == (error ? -1 : 0));
	assert(!error || errno == error);
	assert(callbacks == total);
}

/* A reset for which a callback failed is repeated until it succeeds. */
static void open_again_callback_fails(void)
{
	set_mode(1);
	open_avc(NULL);
	add_reset_callback();
	expect_known(1, 1);

	callback_error = EIO;
	expect_open("1", 1, EIO, 1);
	expect_open("1", 1, EIO, 2);
	expect_open(NULL, 0, EIO, 3);
	/* The mode is enforcing even so. */
	expect_known(0, 2);
	callback_error = 0;
	expect_open("1", 1, 0, 4);
	expect_open("1", 1, 0, 4);
	expect_open(NULL, 0, 0, 4);

	/* Permissive mode does not need the reset, but does not cancel it. */
	expect_open(NULL, 1, 0, 4);
	callback_error = EIO;
	expect_open("1", 1, EIO, 5);
	expect_open(NULL, 1, 0, 5);
	expect_open("1", 1, EIO, 6);
	callback_error = 0;
	/* Any other reset that succeeds will do. */
	assert(avc_reset() == 0 && callbacks == 7);
	expect_open("1", 1, 0, 7);

	/* A new AVC has no callbacks and nothing to repeat. */
	expect_open(NULL, 1, 0, 7);
	callback_error = EIO;
	expect_open("1", 1, EIO, 8);
	avc_destroy();
	expect_open("1", 1, 0, 8);
	add_reset_callback();
	expect_open("1", 1, 0, 8);
}

static int setenforce_error;
static unsigned modes[2];

static int setenforce_callback(int enforcing)
{
	modes[enforcing]++;
	errno = setenforce_error;
	return setenforce_error ? -1 : 0;
}

/* Expect this result, and this many calls of each callback in total. */
static void expect_updated(int rc, int error, unsigned resets,
			   unsigned permissive, unsigned enforcing)
{
	errno = 0;
	assert(selinux_status_updated() == rc);
	assert(rc >= 0 || errno == error);
	assert(callbacks == resets);
	assert(modes[0] == permissive && modes[1] == enforcing);
}

/* With a fixed mode the AVC does not follow the system, but reports it. */
static void setenforce_fixed_mode(void)
{
	selinux_set_callback(SELINUX_CB_SETENFORCE,
			     (union selinux_callback){
				     .func_setenforce = setenforce_callback });
	set_mode(1);
	open_avc("1");
	add_reset_callback();

	set_mode(0);
	expect_updated(1, 0, 0, 1, 0);
	policyloads++;
	set_mode(0);
	expect_updated(1, 0, 1, 1, 0);
	set_mode(1);
	expect_updated(1, 0, 1, 1, 1);
	expect_updated(0, 0, 1, 1, 1);
}

/* The status page can be used without an AVC. */
static void setenforce_without_avc(void)
{
	selinux_set_callback(SELINUX_CB_SETENFORCE,
			     (union selinux_callback){
				     .func_setenforce = setenforce_callback });
	set_mode(0);
	assert(selinux_status_open(0) == 0);
	set_mode(1);
	expect_updated(1, 0, 0, 0, 1);
	set_mode(0);
	expect_updated(1, 0, 0, 1, 1);
	policyloads++;
	set_mode(0);
	expect_updated(1, 0, 0, 1, 1);

	/* An AVC opened before a change is reported follows the system. */
	set_mode(1);
	expect_updated(1, 0, 0, 1, 2);
	set_mode(0);
	assert(avc_open(NULL, 0) == 0);
	add_reset_callback();
	set_mode(1);
	expect_updated(1, 0, 1, 1, 2);
	expect_known(0, 1);
}

static void start_permissive(void)
{
	selinux_set_callback(SELINUX_CB_SETENFORCE,
			     (union selinux_callback){
				     .func_setenforce = setenforce_callback });
	set_mode(0);
	assert(avc_open(NULL, 0) == 0);
	add_reset_callback();
	expect_known(1, 1);
}

/* A callback that fails for the reset is called again until it succeeds. */
static void setenforce_reset_fails(void)
{
	start_permissive();

	/* Without a failure there is one call of each. */
	set_mode(1);
	expect_updated(1, 0, 1, 0, 1);
	expect_updated(0, 0, 1, 0, 1);
	set_mode(0);
	expect_updated(1, 0, 1, 1, 1);

	/* The mode change is only reported after the reset has succeeded. */
	callback_error = EIO;
	set_mode(1);
	expect_updated(-1, EIO, 2, 1, 1);
	expect_updated(-1, EIO, 3, 1, 1);
	/* Checks go on with the new mode, and repeat the reset as well. */
	expect_known(0, 2);
	assert(callbacks > 3 && modes[1] == 1);
	callback_error = 0;
	callbacks = 0;
	expect_updated(1, 0, 1, 1, 2);
	expect_updated(0, 0, 1, 1, 2);
	expect_known(0, 3);

	/* Permissive mode does not need the reset. */
	set_mode(0);
	expect_updated(1, 0, 1, 2, 2);
	callback_error = EIO;
	set_mode(1);
	expect_updated(-1, EIO, 2, 2, 2);
	set_mode(0);
	expect_updated(1, 0, 2, 3, 2);

	/* With a policy load there is one reset for both. */
	set_mode(1);
	expect_updated(-1, EIO, 3, 3, 2);
	callback_error = 0;
	policyloads++;
	set_mode(1);
	expect_updated(1, 0, 4, 3, 3);
	expect_updated(0, 0, 4, 3, 3);

	/* avc_open() may have repeated the reset, but not the notification. */
	set_mode(0);
	expect_updated(1, 0, 4, 4, 3);
	callback_error = EIO;
	set_mode(1);
	expect_updated(-1, EIO, 5, 4, 3);
	callback_error = 0;
	expect_open(NULL, 0, 0, 6);
	expect_updated(1, 0, 6, 4, 4);
	expect_updated(0, 0, 6, 4, 4);
}

/* A notification that fails is repeated, without another reset. */
static void setenforce_notification_fails(void)
{
	start_permissive();

	setenforce_error = EPERM;
	set_mode(1);
	expect_updated(-1, EPERM, 1, 0, 1);
	expect_updated(-1, EPERM, 1, 0, 2);
	setenforce_error = 0;
	expect_updated(1, 0, 1, 0, 3);
	expect_updated(0, 0, 1, 0, 3);

	/* Permissive mode is reported in the same way. */
	setenforce_error = EPERM;
	set_mode(0);
	expect_updated(-1, EPERM, 1, 1, 3);
	setenforce_error = 0;
	expect_updated(1, 0, 1, 2, 3);

	/* A policy load resets the cache, but does not replace it. */
	setenforce_error = EPERM;
	set_mode(1);
	expect_updated(-1, EPERM, 2, 2, 4);
	policyloads++;
	set_mode(1);
	expect_updated(-1, EPERM, 3, 2, 5);
	setenforce_error = 0;
	expect_updated(1, 0, 3, 2, 6);

	/* Both fail: the reset has to succeed first. */
	set_mode(0);
	expect_updated(1, 0, 3, 3, 6);
	callback_error = EIO;
	setenforce_error = EPERM;
	set_mode(1);
	expect_updated(-1, EIO, 4, 3, 6);
	callback_error = 0;
	expect_updated(-1, EPERM, 5, 3, 7);
	setenforce_error = 0;
	expect_updated(1, 0, 5, 3, 8);
	expect_updated(0, 0, 5, 3, 8);

	/* A new AVC has nothing to repeat. */
	setenforce_error = EPERM;
	set_mode(0);
	expect_updated(-1, EPERM, 5, 4, 8);
	avc_destroy();
	setenforce_error = 0;
	assert(avc_open(NULL, 0) == 0);
	policyloads++;
	set_mode(0);
	expect_updated(1, 0, 5, 4, 8);
}

/* Without a status page the mode must not depend on notifications. */
static void lost_notification(void)
{
	char path[128];

	set_mode(1);
	snprintf(path, sizeof(path), "%s/status", root);
	assert(unlink(path) == 0);
	assert(selinux_status_open(1) == 1);
	expect_unknown(0);
	put("enforce", "0", 1);
	expect_unknown(1);
	put("enforce", "1", 1);
	expect_unknown(0);
}

/* The policy has no passwd class. */
static void passwd_access(void)
{
	set_mode(1);
	assert(selinux_check_passwd_access(1) == -1);
	set_mode(0);
	assert(selinux_check_passwd_access(1) == 0);
	set_mode(1);
	set_deny_unknown(0);
	assert(selinux_check_passwd_access(1) == 0);
}

static int rm(const char *path, const struct stat *sb, int flag,
	      struct FTW *ftw)
{
	(void)sb;
	(void)flag;
	(void)ftw;
	return remove(path);
}

/* The AVC is opened once per process, so each case needs its own. */
static void run(void (*test)(void))
{
	int status;
	pid_t pid;

	set_deny_unknown(1);
	pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		test();
		_exit(0);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	cases++;
}

int main(void)
{
	assert(mkdtemp(root));
	put("class/service/index", "2", 1);
	put("class/service/perms/start", "1", 1);
	/* not the selinuxfs of the host, if it has one */
	fini_selinuxmnt();
	set_selinuxmnt(root);
	selinux_set_callback(SELINUX_CB_LOG,
			     (union selinux_callback){ .func_log = quiet });

	run(follows_system_mode);
	run(fixed_enforcing);
	run(fixed_permissive);
	run(open_again);
	run(open_again_cached);
	run(open_again_callback_fails);
	run(setenforce_fixed_mode);
	run(setenforce_without_avc);
	run(setenforce_reset_fails);
	run(setenforce_notification_fails);
	run(lost_notification);
	run(passwd_access);

	assert(nftw(root, rm, 8, FTW_DEPTH | FTW_PHYS) == 0);
	printf("unknown classes and permissions: %u cases passed\n", cases);
	return 0;
}
