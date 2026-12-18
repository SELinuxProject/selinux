/*
 * Check that newrole can detach the new shell or command from the
 * controlling terminal of the caller.
 *
 * newrole does this if standard input is not a terminal: no terminal is
 * relabeled for the new context then, but the new process would still reach
 * the terminal of the caller as /dev/tty. The process has to stay in its
 * process group, so that an interrupt typed at the terminal still ends it.
 * A terminal on standard input that has no name is refused: it would be
 * neither relabeled nor given up. That includes one whose line discipline
 * has it look like no terminal.
 *
 * The name of the terminal goes to PAM and into the audit record. The caller
 * can open the terminal by a name of its choice, with spaces and with fields
 * of an audit record in it, and ttyname() returns that name; newrole only
 * takes the name of a device in /dev.
 *
 * newrole.c is compiled into the test. A pseudoterminal is made the
 * controlling terminal of a session that the test starts, so neither
 * SELinux nor a privilege is needed.
 */
#define _GNU_SOURCE
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The line discipline that answers nothing, since Linux 4.14 */
#ifndef N_NULL
#define N_NULL 27
#endif

/* What ttyname_r() fails with, if anything, e.g. for a terminal of a devpts
 * that is not mounted here. */
static int ttyname_errno;

static int test_ttyname_r(int fd, char *buf, size_t size)
{
	if (ttyname_errno)
		return ttyname_errno;
	return ttyname_r(fd, buf, size);
}

/* main() of newrole.c is not used here */
int newrole_main(int argc, char *argv[]);
#define main newrole_main
#define ttyname_r test_ttyname_r
#include "../newrole.c"
#undef ttyname_r
#undef main

static int failures;

static void check(const char *what, int ok)
{
	dprintf(STDOUT_FILENO, "%s: %s\n", ok ? "ok" : "FAIL", what);
	if (!ok)
		failures++;
}

static int have_dev_tty(void)
{
	int fd = open("/dev/tty", O_RDWR | O_NOCTTY);

	if (fd < 0)
		return 0;
	close(fd);
	return 1;
}

static void check_name(const char *name, int accepted)
{
	char what[256];
	size_t n = 0;

	n += snprintf(what, sizeof(what), "the name ");
	for (const char *p = name; *p && n < sizeof(what) - 20; p++) {
		if (*p > 0x20 && *p < 0x7f)
			what[n++] = *p;
		else
			n += snprintf(what + n, sizeof(what) - n, "\\%03o",
				      (unsigned char)*p);
	}
	snprintf(what + n, sizeof(what) - n, " is %s",
		 accepted ? "taken" : "refused");
	check(what, tty_name_ok(name) == accepted);
}

/* What the new shell or command is: a child of the process on the terminal. */
__attribute__((noreturn)) static void command(const char *slave_name, int ready)
{
	pid_t session = getsid(0), group = getpgrp();
	int fd;

	char buf[64], *name;
	int fds[2], ldisc;

	/* standard input: the terminal, then a pipe */
	fd = open(slave_name, O_RDWR);
	if (fd < 0 || pipe(fds) < 0 || dup2(fd, STDIN_FILENO) < 0)
		_exit(2);
	close(fd);
	check("a terminal on standard input has its name",
	      !get_tty_name(buf, sizeof(buf), &name) && name &&
		      !strcmp(name, slave_name));
	ttyname_errno = ENODEV;
	check("a terminal without a name is refused",
	      get_tty_name(buf, sizeof(buf), &name));
	ttyname_errno = 0;
	check("a terminal with a name that is too long is refused",
	      get_tty_name(buf, 4, &name));

	check_name("/dev/pts/0", 1);
	check_name("/dev/tty1", 1);
	check_name("/dev/ttyS0", 1);
	check_name("/dev/console", 1);
	check_name("/dev/lxc/tty1", 1);
	check_name("/dev/serial/by-id/usb-FTDI_FT232R-if00-port0", 1);
	check_name(slave_name, 1);
	check_name("/tmp/tmpdir/pts res=failed terminal=/1", 0);
	check_name("/dev/shm/pts res=failed terminal=/1", 0);
	check_name("/dev/shm/pts\x1d/1", 0);
	check_name("/dev/pts/1\n", 0);
	check_name("/dev/shm/a=b/1", 0);
	check_name("/tmp/pts/1", 0);
	check_name("/dev/../tmp/pts/1", 0);
	check_name("pts/1", 0);

	/*
	 * Any process on the terminal can set a line discipline with which
	 * the terminal answers neither ttyname() nor isatty(), and the
	 * command can set the usual one again.
	 */
	ldisc = N_NULL;
	if (ioctl(STDIN_FILENO, TIOCSETD, &ldisc) < 0) {
		dprintf(STDOUT_FILENO, "skip: no N_NULL line discipline: %s\n",
			strerror(errno));
	} else {
		check("the terminal looks like none with N_NULL",
		      !isatty(STDIN_FILENO) && !ttyname(STDIN_FILENO));
		check("a terminal with N_NULL is refused",
		      get_tty_name(buf, sizeof(buf), &name) && !name);
		ldisc = N_TTY;
		check("the terminal is one again with N_TTY",
		      !ioctl(STDIN_FILENO, TIOCSETD, &ldisc) &&
			      isatty(STDIN_FILENO));
		check("and has its name",
		      !get_tty_name(buf, sizeof(buf), &name) && name &&
			      !strcmp(name, slave_name));
	}

	ttyname_errno = ENODEV;
	if (dup2(fds[0], STDIN_FILENO) < 0)
		_exit(2);
	check("a pipe has no name and is not refused",
	      !get_tty_name(buf, sizeof(buf), &name) && !name);
	ttyname_errno = 0;
	check("nor without the failure",
	      !get_tty_name(buf, sizeof(buf), &name) && !name);
	close(fds[0]);
	close(fds[1]);

	check("the command has the terminal at first", have_dev_tty());
	check("the terminal is given up", !drop_controlling_tty());
	check("/dev/tty is gone", !have_dev_tty() && errno == ENXIO);
	check("the command is in its session and process group",
	      getsid(0) == session && getpgrp() == group);

	/* opening the terminal by its name does not bring it back */
	fd = open(slave_name, O_RDWR);
	check("the terminal does not come back by opening it",
	      fd >= 0 && !have_dev_tty() && ioctl(fd, TIOCSCTTY, 0) < 0 &&
		      !have_dev_tty());

	if (fork() == 0)
		_exit(have_dev_tty());
	wait(&fd);
	check("a child of the command has no /dev/tty either",
	      WIFEXITED(fd) && WEXITSTATUS(fd) == 0);

	check("nothing to give up is not an error", !drop_controlling_tty());

	/* wait for the interrupt that is typed at the terminal */
	if (write(ready, failures ? "F" : "K", 1) != 1)
		_exit(2);
	sleep(10);
	_exit(3);
}

/* What newrole and the shell of the caller are: the session of a terminal. */
__attribute__((noreturn)) static void session(int master,
					      const char *slave_name)
{
	int fd, status, ready[2];
	char result = '?';
	pid_t pid;

	if (setsid() < 0 || (fd = open(slave_name, O_RDWR)) < 0 ||
	    (ioctl(fd, TIOCSCTTY, 0) < 0 && !have_dev_tty()) ||
	    pipe(ready) < 0) {
		perror("session");
		_exit(1);
	}
	signal(SIGINT, SIG_IGN);

	pid = fork();
	if (pid < 0)
		_exit(1);
	if (pid == 0) {
		signal(SIGINT, SIG_DFL);
		close(ready[0]);
		command(slave_name, ready[1]);
	}
	close(ready[1]);
	if (read(ready[0], &result, 1) != 1 || result != 'K')
		failures++;

	/* Ctrl-C */
	if (write(master, "\003", 1) != 1)
		failures++;
	if (waitpid(pid, &status, 0) != pid)
		_exit(1);
	check("an interrupt at the terminal still ends the command",
	      WIFSIGNALED(status) && WTERMSIG(status) == SIGINT);
	check("the caller keeps the terminal", have_dev_tty());
	_exit(failures ? 1 : 0);
}

int main(void)
{
	int master, status;
	char *slave_name;
	pid_t pid;

	master = posix_openpt(O_RDWR | O_NOCTTY);
	if (master < 0 || grantpt(master) || unlockpt(master) ||
	    !(slave_name = ptsname(master))) {
		perror("pty");
		return 2;
	}

	pid = fork();
	if (pid < 0)
		return 2;
	if (pid == 0)
		session(master, slave_name);
	if (waitpid(pid, &status, 0) != pid)
		return 2;
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		failures++;

	/* without any terminal: a session of its own, as under cron */
	pid = fork();
	if (pid < 0)
		return 2;
	if (pid == 0) {
		if (setsid() < 0)
			_exit(2);
		check("no controlling terminal is not an error",
		      !have_dev_tty() && !drop_controlling_tty());
		_exit(failures ? 1 : 0);
	}
	if (waitpid(pid, &status, 0) != pid)
		return 2;
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		failures++;

	return failures ? 1 : 0;
}
