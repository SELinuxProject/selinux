/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <selinux/selinux.h>
#include "setrans_internal.h"

#define RAW "system_u:object_r:etc_t:s0"
#define OTHER "system_u:object_r:usr_t:s0"
#define COLORS "#000000 #ffffff #000000 #ffffff #d2b48c #ffa500 #000000 #008000"

static bool daemon_present;
static struct sockaddr_un daemon_addr;
static unsigned connects;

int __real_access(const char *path, int mode);
int __real_connect(int fd, const struct sockaddr *addr, socklen_t len);

int __wrap_access(const char *path, int mode);
int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len);
int __wrap_clock_gettime(clockid_t clk, struct timespec *ts);

/*
 * libselinux reuses an answer of mcstransd only during the second in which
 * it got it: keep its clock still, or the second request for a context can
 * come a second later and find that the stand-in has gone.
 */
int __wrap_clock_gettime(clockid_t clk, struct timespec *ts)
{
	assert(clk == CLOCK_MONOTONIC);
	ts->tv_sec = 1000;
	ts->tv_nsec = 0;
	return 0;
}

/* Decide what libselinux finds when it first looks for the mcstransd socket. */
int __wrap_access(const char *path, int mode)
{
	if (strcmp(path, SETRANS_UNIX_SOCKET) != 0)
		return __real_access(path, mode);
	if (daemon_present)
		return 0;
	errno = ENOENT;
	return -1;
}

/* Never talk to a real mcstransd: every connection goes to the stand-in. */
int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
	(void)addr;
	(void)len;
	connects++;
	return __real_connect(fd, (const struct sockaddr *)&daemon_addr,
			      sizeof(daemon_addr));
}

/* Answer one request with COLORS, as mcstransd does for a known context. */
static void serve_colors(int listener)
{
	uint32_t request[3];
	uint32_t reply[3] = { RAW_CONTEXT_TO_COLOR, sizeof(COLORS), 0 };
	char data[sizeof(RAW) + 1];
	int fd = accept(listener, NULL, NULL);

	assert(fd >= 0);
	assert(recv(fd, request, sizeof(request), MSG_WAITALL) ==
	       (ssize_t)sizeof(request));
	assert(request[0] == RAW_CONTEXT_TO_COLOR);
	assert(request[1] == sizeof(RAW) && request[2] == 1);
	assert(recv(fd, data, sizeof(data), MSG_WAITALL) ==
	       (ssize_t)sizeof(data));
	assert(memcmp(data, RAW, sizeof(RAW)) == 0);
	assert(write(fd, reply, sizeof(reply)) == (ssize_t)sizeof(reply));
	assert(write(fd, COLORS, sizeof(COLORS)) == (ssize_t)sizeof(COLORS));
	close(fd);
}

static void without_daemon(void)
{
	char stale[] = "stale";
	char *out = stale;

	/* The first call finds no socket: this is not a success. */
	errno = 0;
	assert(selinux_raw_context_to_color(RAW, &out) == -1);
	assert(errno == ENOENT);
	assert(!out);

	/* Later calls skip the socket check and must still set errno. */
	out = stale;
	errno = 0;
	assert(selinux_raw_context_to_color(RAW, &out) == -1);
	assert(errno == ENOENT);
	assert(!out);

	/* Translation has a meaningful fallback, the context itself. */
	assert(selinux_raw_to_trans_context(RAW, &out) == 0);
	assert(out && strcmp(out, RAW) == 0);
	free(out);
	assert(selinux_trans_to_raw_context(RAW, &out) == 0);
	assert(out && strcmp(out, RAW) == 0);
	free(out);

	/* None of this may cost a connection attempt. */
	assert(connects == 0);
}

static void with_daemon(void)
{
	char dir[] = "/tmp/test-raw-context-to-color-XXXXXX";
	char *out = NULL;
	int listener, status;
	pid_t pid;

	assert(mkdtemp(dir));
	daemon_addr.sun_family = AF_UNIX;
	snprintf(daemon_addr.sun_path, sizeof(daemon_addr.sun_path), "%s/s",
		 dir);
	listener = socket(AF_UNIX, SOCK_STREAM, 0);
	assert(listener >= 0);
	assert(bind(listener, (const struct sockaddr *)&daemon_addr,
		    sizeof(daemon_addr)) == 0);
	assert(listen(listener, 1) == 0);
	pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		serve_colors(listener);
		_exit(0);
	}
	close(listener);
	daemon_present = true;

	/* Asked once, then answered from the per-thread cache. */
	for (unsigned i = 0; i < 2; i++) {
		assert(selinux_raw_context_to_color(RAW, &out) == 0);
		assert(out && strcmp(out, COLORS) == 0);
		free(out);
	}
	assert(connects == 1);

	/* A daemon that went away is reported like one that never ran. */
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	assert(unlink(daemon_addr.sun_path) == 0);
	assert(rmdir(dir) == 0);
	assert(selinux_raw_context_to_color(OTHER, &out) == -1);
	assert(!out);
	assert(connects == 2);
}

/* libselinux looks for the socket once per process: one process per case. */
static void run(void (*scenario)(void))
{
	int status;
	pid_t pid = fork();

	assert(pid >= 0);
	if (pid == 0) {
		scenario();
		_exit(0);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(void)
{
	run(without_daemon);
	run(with_daemon);
	puts("raw context to color: absent and present mcstransd cases passed");
	return 0;
}
