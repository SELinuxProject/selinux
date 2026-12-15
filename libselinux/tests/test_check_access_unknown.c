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

static char root[] = "/tmp/check-access-unknown-XXXXXX";
static unsigned cases;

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
	const uint32_t page[5] = { 1, sequence += 2, (uint32_t)enforcing, 1,
				   1 };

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
	set_selinuxmnt(root);
	selinux_set_callback(SELINUX_CB_LOG,
			     (union selinux_callback){ .func_log = quiet });

	run(follows_system_mode);
	run(fixed_enforcing);
	run(fixed_permissive);
	run(open_again);
	run(lost_notification);
	run(passwd_access);

	assert(nftw(root, rm, 8, FTW_DEPTH | FTW_PHYS) == 0);
	printf("unknown classes and permissions: %u cases passed\n", cases);
	return 0;
}
