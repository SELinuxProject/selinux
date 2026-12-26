/*
 * Drive mcstransd down every way it can end and compare the status it exits
 * with, and make sure its socket is gone afterwards.  Calls that would want
 * privileges or reach the host are swapped out, so no root or SELinux needed.
 */
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <syslog.h>
#include <unistd.h>
#include <sys/capability.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>

#define SOCKET_LEFT_BEHIND 99

enum step {
	STEP_GETUID,
	STEP_INIT,
	STEP_SOCKET,
	STEP_BIND,
	STEP_LISTEN,
	STEP_CHMOD,
	STEP_CAPS,
	STEP_DAEMON,
	STEP_POLL,
	STEP_RELOAD,
	STEP_TERMINATE,
};

static enum step stop_at;
static bool bound;

static int fail_at(enum step step)
{
	if (step != stop_at)
		return 0;
	errno = EIO;
	return -1;
}

static int test_bind(void)
{
	if (fail_at(STEP_BIND))
		return -1;
	bound = true;
	return 0;
}

static int test_unlink(void)
{
	bound = false;
	return 0;
}

static int test_poll(void)
{
	if (fail_at(STEP_POLL))
		return -1;
	raise(stop_at == STEP_RELOAD ? SIGHUP : SIGTERM);
	errno = EINTR;
	return -1;
}

int mcstransd_main(int argc, char *argv[]);

#undef DEBUG
#undef syslog
#define main mcstransd_main
#define getuid() fail_at(STEP_GETUID)
#define syslog(priority, ...) (void)snprintf(NULL, 0, __VA_ARGS__)
#define socket(domain, type, protocol) \
	(fail_at(STEP_SOCKET) ? -1 : socket(domain, type, protocol))
#define bind(fd, addr, len) test_bind()
#define listen(fd, backlog) fail_at(STEP_LISTEN)
#define chmod(path, mode) fail_at(STEP_CHMOD)
#define unlink(path) test_unlink()
#define cap_init() NULL
#define cap_set_proc(caps) fail_at(STEP_CAPS)
#define cap_free(caps) (void)(caps)
#define daemon(nochdir, noclose) fail_at(STEP_DAEMON)
#define poll(fds, nfds, timeout) test_poll()
#include "../src/mcstransd.c"
#undef main

int init_translations(void)
{
	return fail_at(restart_daemon ? STEP_RELOAD : STEP_INIT);
}

void finish_context_translations(void)
{
}

int trans_context(const char *UNUSED(in), char **UNUSED(out))
{
	return -1;
}

int untrans_context(const char *UNUSED(in), char **UNUSED(out))
{
	return -1;
}

int init_colors(void)
{
	return 0;
}

void finish_context_colors(void)
{
}

int raw_color(const char *UNUSED(raw), char **UNUSED(color_str))
{
	return -1;
}

static void check_socket_removed(void)
{
	if (bound)
		_exit(SOCKET_LEFT_BEHIND);
}

static int check(const char *name, enum step step, int expected)
{
	char progname[] = SETRANSD_PROGNAME;
	char *argv[] = { progname, NULL };
	int status;
	pid_t pid = fork();

	if (pid == 0) {
		stop_at = step;
		alarm(30);
		atexit(check_socket_removed);
		exit(mcstransd_main(1, argv));
	}
	if (pid < 0 || waitpid(pid, &status, 0) != pid) {
		perror(name);
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != expected) {
		fprintf(stderr, "%s: status %#x, expected exit(%d)\n", name,
			status, expected);
		return 1;
	}
	return 0;
}

int main(void)
{
	int failed = 0;

	failed += check("getuid", STEP_GETUID, 4);
	failed += check("init_translations", STEP_INIT, 1);
	failed += check("socket", STEP_SOCKET, 1);
	failed += check("bind", STEP_BIND, 1);
	failed += check("listen", STEP_LISTEN, 1);
	failed += check("chmod", STEP_CHMOD, 1);
	failed += check("cap_set_proc", STEP_CAPS, 255);
	failed += check("daemon", STEP_DAEMON, 1);
	failed += check("poll", STEP_POLL, 1);
	failed += check("reload", STEP_RELOAD, 1);
	failed += check("terminate", STEP_TERMINATE, 0);

	if (failed)
		return 1;
	puts("mcstransd exit status: passed");
	return 0;
}
