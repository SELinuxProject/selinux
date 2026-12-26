/*
 * Exercise the shadow passwd authentication of a newrole built with PAMH=n
 * AUDIT_LOG_PRIV=y.  The uids and capabilities of a setuid root program are
 * simulated, so the test itself runs without any privilege.
 */
#define _GNU_SOURCE
#include <cap-ng.h>
#include <fcntl.h>
#include <libaudit.h>
#include <pwd.h>
#include <shadow.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/selinux.h>

#define CALLER_UID 1000
#define LOGIN_UID 2000
#define CAP(c) (UINT64_C(1) << (c))

/* how a run of newrole can end */
#define SHELL_STARTED 42
#define CHECK_FAILED 43
#define REFUSED 255

#define CHECK(cond) check(cond, #cond, __LINE__)

static uid_t ruid = CALLER_UID, euid, suid;
static uint64_t permitted = UINT64_MAX, effective = UINT64_MAX, wanted;
static bool keep_caps;

static const uid_t no_uid = (uid_t)-1;
static uid_t login_uid; /* what audit_getloginuid() answers */
static uid_t shadow_reader; /* sole euid that gets at shadow entries */
static char typed[16];

static void check(bool ok, const char *what, int line)
{
	if (ok)
		return;
	fprintf(stderr, "FAIL line %d: %s\n", line, what);
	_exit(CHECK_FAILED);
}

static bool runs_as_caller_with(uint64_t caps)
{
	return euid == ruid && suid == ruid && permitted == caps &&
	       effective == caps;
}

static int mock_setresuid(uid_t r, uid_t e, uid_t s)
{
	bool was_root = !ruid || !euid || !suid;

	if (!euid && e)
		effective = 0;
	ruid = r;
	euid = e;
	suid = s;
	if (was_root && ruid && euid && suid && !keep_caps)
		permitted = effective = 0;
	return 0;
}

static int mock_prctl(int option, int arg)
{
	CHECK(option == PR_SET_KEEPCAPS);
	keep_caps = arg;
	return 0;
}

static int mock_capng_update(capng_act_t action, unsigned int cap)
{
	CHECK(action == CAPNG_ADD);
	wanted |= CAP(cap);
	return 0;
}

static int mock_capng_apply(void)
{
	if (wanted & ~permitted)
		return -1;
	permitted = effective = wanted;
	return 0;
}

static struct passwd *mock_getpwuid(uid_t uid)
{
	static char name[16], dir[] = "/", shell[] = "/bin/sh";
	static struct passwd pw;

	CHECK(!environ);
	snprintf(name, sizeof(name), "user%u", (unsigned int)uid);
	pw.pw_name = name;
	pw.pw_uid = uid;
	pw.pw_dir = dir;
	pw.pw_shell = shell;
	return &pw;
}

/* Every account uses its own name as password. */
static struct spwd *mock_getspnam(const char *name)
{
	static char copy[16];
	static struct spwd sp;

	CHECK(!environ);
	if (euid != shadow_reader)
		return NULL;
	snprintf(copy, sizeof(copy), "%s", name);
	sp.sp_namp = copy;
	sp.sp_pwdp = copy;
	return &sp;
}

static char *mock_crypt(const char *key)
{
	static char hash[16];

	snprintf(hash, sizeof(hash), "%s", key);
	return hash;
}

static char *mock_getpass(void)
{
	CHECK(runs_as_caller_with(CAP(CAP_AUDIT_WRITE)));
	return typed;
}

/* newrole asks this before it looks at any of its arguments. */
static int mock_is_selinux_enabled(void)
{
	CHECK(runs_as_caller_with(CAP(CAP_AUDIT_WRITE)));
	return 1;
}

static int mock_getprevcon(char **con)
{
	*con = strdup("staff_u:staff_r:staff_t:s0");
	return *con ? 0 : -1;
}

static int mock_audit_log(void)
{
	CHECK(runs_as_caller_with(CAP(CAP_AUDIT_WRITE)));
	return 1;
}

static __attribute__((__noreturn__)) void mock_execv(void)
{
	const char *value = getenv("NEWROLE_TEST");

	CHECK(runs_as_caller_with(0));
	CHECK(value && !strcmp(value, "preserved"));
	_exit(SHELL_STARTED);
}

#define getuid() ruid
#define setresuid(r, e, s) mock_setresuid(r, e, s)
#define setresgid(r, e, s) 0
#define prctl(option, arg, ...) mock_prctl(option, arg)
#define capng_setpid(pid) ((void)0)
#define capng_clear(set) (wanted = 0)
#define capng_update(action, type, cap) mock_capng_update(action, cap)
#define capng_apply(set) mock_capng_apply()
#define setpwent() ((void)0)
#define endpwent() ((void)0)
#define getpwuid(uid) mock_getpwuid(uid)
#define setspent() ((void)0)
#define endspent() ((void)0)
#define getspnam(name) mock_getspnam(name)
#define getusershell() "/bin/sh"
#define endusershell() ((void)0)
#define crypt(key, salt) mock_crypt(key)
#define getpass(prompt) mock_getpass()
#define is_selinux_enabled() mock_is_selinux_enabled()
#define security_getenforce() 1
#define getprevcon(con) mock_getprevcon(con)
#define security_check_context(con) 0
#define setexeccon(con) 0
#define audit_getloginuid() login_uid
#define audit_open() open("/dev/null", O_WRONLY)
#define audit_log_user_message(fd, type, msg, host, addr, tty, result) \
	((void)(tty), (void)(result), mock_audit_log())
#define execv(path, argv) mock_execv()

static int newrole_main(int argc, char *argv[]);
#define main newrole_main
#include "../newrole.c"
#undef main

static int run(uid_t login, uid_t reader, const char *password)
{
	char name[] = "newrole", role[] = "-rsysadm_r", type[] = "-tsysadm_t";
	char preserve[] = "-p";
	char *argv[] = { name, role, type, preserve, NULL };
	int status = 0;
	pid_t pid = fork();

	CHECK(pid >= 0);
	if (!pid) {
		login_uid = login;
		shadow_reader = reader;
		snprintf(typed, sizeof(typed), "%s", password);
		/* without a tty on stdin newrole relabels nothing */
		close(STDIN_FILENO);
		_exit(newrole_main(4, argv));
	}
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status));
	return WEXITSTATUS(status);
}

int main(void)
{
	CHECK(setenv("NEWROLE_TEST", "preserved", 1) == 0);

	/* the entry is readable by root alone */
	CHECK(run(no_uid, 0, "user1000") == SHELL_STARTED);
	CHECK(run(no_uid, 0, "wrong") == REFUSED);

	/* with a login uid, that account is the one authenticated */
	CHECK(run(LOGIN_UID, 0, "user2000") == SHELL_STARTED);
	CHECK(run(LOGIN_UID, 0, "user1000") == REFUSED);

	/* the entry is readable by the caller alone */
	CHECK(run(no_uid, CALLER_UID, "user1000") == SHELL_STARTED);
	CHECK(run(no_uid, CALLER_UID, "wrong") == REFUSED);

	/* the entry is readable by no one */
	CHECK(run(no_uid, no_uid, "user1000") == REFUSED);

	puts("PASS newrole shadow authentication");
	return 0;
}
