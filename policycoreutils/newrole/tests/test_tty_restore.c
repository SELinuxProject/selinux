/*
 * Regression test for newrole: the label of the terminal has to be put back
 * when a signal ends the session, not only when the shell exits by itself.
 *
 * newrole.c is built into this program, without PAM and audit support, and
 * its main() is run from a session on a pseudo terminal. The calls that need
 * a SELinux kernel, a policy or the user databases are replaced: the label of
 * the terminal is kept in memory shared with the test and the shell of the
 * user is this program, see test_shell().
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <shadow.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/selinux.h>

int test_is_selinux_enabled(void);
int test_security_getenforce(void);
int test_getprevcon(char **con);
int test_security_check_context(const char *con);
int test_trans_to_raw_context(const char *trans, char **rawp);
int test_compute_relabel_raw(const char *scon, const char *tcon,
			     security_class_t tclass, char **newcon);
security_class_t test_string_to_security_class(const char *name);
int test_fgetfilecon_raw(int fd, char **con);
int test_fsetfilecon_raw(int fd, const char *con);
int test_setexeccon(const char *con);
struct passwd *test_getpwuid(uid_t uid);
char *test_getusershell(void);
struct spwd *test_getspnam(const char *name);
char *test_getpass(const char *prompt);
char *test_crypt(const char *key, const char *salt);

int newrole_main(int argc, char *argv[]);
#define main newrole_main
#define is_selinux_enabled test_is_selinux_enabled
#define security_getenforce test_security_getenforce
#define getprevcon test_getprevcon
#define security_check_context test_security_check_context
#define selinux_trans_to_raw_context test_trans_to_raw_context
#define security_compute_relabel_raw test_compute_relabel_raw
#define string_to_security_class test_string_to_security_class
#define fgetfilecon_raw test_fgetfilecon_raw
#define fsetfilecon_raw test_fsetfilecon_raw
#define setexeccon test_setexeccon
#define getpwuid test_getpwuid
#define getusershell test_getusershell
#define getspnam test_getspnam
#define getpass test_getpass
#define crypt test_crypt
#include "../newrole.c"
#undef main

#define TEST_LOGIN_CONTEXT "user_u:user_r:user_t"
#define TEST_LOGIN_TTY_LABEL "user_u:object_r:user_tty_device_t"
#define TEST_NEWROLE_TTY_LABEL "user_u:object_r:other_tty_device_t"
#define TEST_LABEL_SIZE 128
#define TEST_SHELL_READY "shell is ready"
/* Where the shell reports the signals it catches; newrole passes it on. */
#define TEST_REPORT_FD 9

static char *test_tty_label; /* shared with newrole: label of the terminal */
static char test_shell_path[PATH_MAX]; /* this program */
static char test_user[] = "user";
static char test_home[] = "/";
static char test_password[] = "password";
static char test_hash[] = "hash";
static volatile sig_atomic_t test_shell_signal;

__attribute__((format(printf, 1, 2), noreturn)) static void
test_fail(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(1);
}

int test_is_selinux_enabled(void)
{
	return 1;
}

int test_security_getenforce(void)
{
	return 1;
}

int test_getprevcon(char **con)
{
	*con = strdup(TEST_LOGIN_CONTEXT);
	return *con ? 0 : -1;
}

int test_security_check_context(const char *con)
{
	(void)con;
	return 0;
}

int test_compute_relabel_raw(const char *scon, const char *tcon,
			     security_class_t tclass, char **newcon)
{
	(void)scon;
	(void)tcon;
	(void)tclass;
	*newcon = strdup(TEST_NEWROLE_TTY_LABEL);
	return *newcon ? 0 : -1;
}

int test_trans_to_raw_context(const char *trans, char **rawp)
{
	*rawp = strdup(trans);
	return *rawp ? 0 : -1;
}

security_class_t test_string_to_security_class(const char *name)
{
	(void)name;
	return 1;
}

int test_fgetfilecon_raw(int fd, char **con)
{
	(void)fd;
	*con = strdup(test_tty_label);
	return *con ? (int)strlen(*con) + 1 : -1;
}

int test_fsetfilecon_raw(int fd, const char *con)
{
	(void)fd;
	snprintf(test_tty_label, TEST_LABEL_SIZE, "%s", con);
	return 0;
}

int test_setexeccon(const char *con)
{
	(void)con;
	return 0;
}

struct passwd *test_getpwuid(uid_t uid)
{
	static struct passwd pw;

	pw.pw_name = test_user;
	pw.pw_uid = uid;
	pw.pw_dir = test_home;
	pw.pw_shell = test_shell_path;
	return &pw;
}

char *test_getusershell(void)
{
	static int listed;

	return listed++ ? NULL : test_shell_path;
}

struct spwd *test_getspnam(const char *name)
{
	static struct spwd sp;

	(void)name;
	sp.sp_pwdp = test_hash;
	return &sp;
}

char *test_getpass(const char *prompt)
{
	(void)prompt;
	return test_password;
}

char *test_crypt(const char *key, const char *salt)
{
	static char hash[sizeof(test_hash)];

	(void)key;
	(void)salt;
	return strcpy(hash, test_hash);
}

static void test_shell_handler(int sig)
{
	char report = (char)sig;

	if (write(TEST_REPORT_FD, &report, 1) == 1 && !test_shell_signal)
		test_shell_signal = sig;
}

/*
 * The shell newrole executes. It says when it runs and then reads the
 * terminal until end of file or until a signal arrives: SIGINT and SIGQUIT
 * terminate it, SIGTERM and SIGHUP are reported to the test first.
 */
static int test_shell(void)
{
	const int sigs[] = { SIGCHLD, SIGHUP, SIGINT, SIGQUIT, SIGTERM };
	struct sigaction sa;
	sigset_t mask;
	size_t i;
	char c;

	/* newrole must not hand the signals it holds back on to the shell */
	if (sigprocmask(SIG_BLOCK, NULL, &mask))
		return 1;
	for (i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
		if (sigismember(&mask, sigs[i])) {
			printf("signal %d is blocked\n", sigs[i]);
			return 1;
		}
	}

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = test_shell_handler;
	if (sigemptyset(&sa.sa_mask) || sigaction(SIGTERM, &sa, NULL) ||
	    sigaction(SIGHUP, &sa, NULL))
		return 1;

	if (puts(TEST_SHELL_READY) == EOF || fflush(stdout))
		return 1;
	while (!test_shell_signal && read(STDIN_FILENO, &c, 1) > 0)
		;
	return test_shell_signal ? 128 + test_shell_signal : 0;
}

/* Run newrole as a login session on the terminal would. */
__attribute__((noreturn)) static void test_newrole(const char *tty, int report)
{
	static char arg0[] = "newrole", arg1[] = "-p", arg2[] = "-t";
	static char arg3[] = "other_t";
	char *args[] = { arg0, arg1, arg2, arg3, NULL };
	int fd;

	if (dup2(report, TEST_REPORT_FD) < 0 || setsid() < 0)
		test_fail("cannot start a session: %s", strerror(errno));
	if (report != TEST_REPORT_FD)
		close(report);

	fd = open(tty, O_RDWR);
	if (fd < 0 || ioctl(fd, TIOCSCTTY, 0) || dup2(fd, STDIN_FILENO) < 0 ||
	    dup2(fd, STDOUT_FILENO) < 0 || dup2(fd, STDERR_FILENO) < 0)
		test_fail("cannot use %s: %s", tty, strerror(errno));
	if (fd > STDERR_FILENO)
		close(fd);

	exit(newrole_main(4, args));
}

/* Read the terminal until the shell says that it runs. */
static void test_wait_for_shell(const char *name, int master)
{
	char screen[1024] = "";
	size_t len = 0;
	ssize_t n;

	while (!strstr(screen, TEST_SHELL_READY)) {
		n = read(master, screen + len, sizeof(screen) - 1 - len);
		if (n <= 0)
			test_fail("%s: no shell was started: %s", name, screen);
		len += (size_t)n;
		screen[len] = '\0';
	}
}

/*
 * Start newrole, end it by typing key on the terminal or by sending it sig,
 * and check its exit status and the label it leaves on the terminal.
 */
static void test_session(const char *name, char key, int sig, int exit_status)
{
	int master, report[2], status, forwarded = 0;
	const char *tty;
	pid_t pid;
	char c;

	master = posix_openpt(O_RDWR | O_NOCTTY);
	if (master < 0) {
		printf("newrole tty label restore: skipped, no pty: %s\n",
		       strerror(errno));
		exit(0);
	}
	if (grantpt(master) || unlockpt(master) || !(tty = ptsname(master)) ||
	    pipe(report))
		test_fail("%s: cannot set up the terminal: %s", name,
			  strerror(errno));

	strcpy(test_tty_label, TEST_LOGIN_TTY_LABEL);
	pid = fork();
	if (pid < 0)
		test_fail("%s: cannot fork: %s", name, strerror(errno));
	if (pid == 0) {
		close(master);
		close(report[0]);
		test_newrole(tty, report[1]);
	}
	close(report[1]);

	test_wait_for_shell(name, master);
	if (strcmp(test_tty_label, TEST_NEWROLE_TTY_LABEL))
		test_fail("%s: newrole did not relabel the terminal: %s", name,
			  test_tty_label);

	if (sig ? kill(pid, sig) : write(master, &key, 1) != 1)
		test_fail("%s: cannot end the session: %s", name,
			  strerror(errno));
	if (waitpid(pid, &status, 0) != pid)
		test_fail("%s: cannot wait for newrole: %s", name,
			  strerror(errno));

	if (strcmp(test_tty_label, TEST_LOGIN_TTY_LABEL))
		test_fail("%s: the terminal is left with the label %s", name,
			  test_tty_label);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != exit_status)
		test_fail("%s: newrole ended with wait status 0x%x, not %d",
			  name, (unsigned int)status, exit_status);

	/* The shell is gone when the last copy of the pipe is closed. */
	while (read(report[0], &c, 1) == 1)
		forwarded |= c == sig;
	if (sig == SIGTERM && !forwarded)
		test_fail("%s: the shell did not get the signal", name);

	close(report[0]);
	close(master);
}

int main(int argc, char *argv[])
{
	const struct rlimit no_core = { 0, 0 };
	sigset_t empty;

	(void)argc;
	if (argv[0][0] == '-')
		return test_shell();

	/* Do not depend on what the caller ignores or blocks. */
	if (sigemptyset(&empty) || sigprocmask(SIG_SETMASK, &empty, NULL) ||
	    signal(SIGINT, SIG_DFL) == SIG_ERR ||
	    signal(SIGQUIT, SIG_DFL) == SIG_ERR ||
	    signal(SIGTERM, SIG_DFL) == SIG_ERR ||
	    signal(SIGHUP, SIG_DFL) == SIG_ERR ||
	    signal(SIGCHLD, SIG_DFL) == SIG_ERR ||
	    setrlimit(RLIMIT_CORE, &no_core))
		test_fail("cannot set up signals: %s", strerror(errno));
	alarm(60);

	if (!realpath("/proc/self/exe", test_shell_path))
		test_fail("cannot find this program: %s", strerror(errno));
	test_tty_label = mmap(NULL, TEST_LABEL_SIZE, PROT_READ | PROT_WRITE,
			      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (test_tty_label == MAP_FAILED)
		test_fail("cannot share memory: %s", strerror(errno));

	test_session("end of file", '\004', 0, 0);
	test_session("Ctrl-C", '\003', 0, 128 + SIGINT);
	test_session("Ctrl-\\", '\034', 0, 128 + SIGQUIT);
	test_session("SIGTERM", 0, SIGTERM, 128 + SIGTERM);
	test_session("SIGHUP", 0, SIGHUP, 128 + SIGHUP);

	munmap(test_tty_label, TEST_LABEL_SIZE);
	printf("newrole tty label restore: 5 sessions passed\n");
	return 0;
}
