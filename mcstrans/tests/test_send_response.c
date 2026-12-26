/* SPDX-License-Identifier: CC0-1.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>

/* Build the daemon into the test to reach its static send_response(). */
int mcstransd_main(int argc, char *argv[]);
#define main mcstransd_main
#include "../src/mcstransd.c"
#undef main

/* The translation engine is not under test. */
int init_translations(void)
{
	return -1;
}

void finish_context_translations(void)
{
}

int trans_context(const char *raw, char **trans)
{
	(void)raw;
	(void)trans;
	return -1;
}

int untrans_context(const char *trans, char **raw)
{
	(void)trans;
	(void)raw;
	return -1;
}

int init_colors(void)
{
	return -1;
}

void finish_context_colors(void)
{
}

int raw_color(const char *raw, char **color_str)
{
	(void)raw;
	(void)color_str;
	return -1;
}

/* Read one response the way libselinux does: header first, then data. */
static void read_response(int fd, uint32_t function, const char *data)
{
	uint32_t hdr[3];
	char buf[MAX_DATA_BUF];
	size_t size = strlen(data) + 1;

	assert(size <= sizeof(buf));
	assert(recv(fd, hdr, sizeof(hdr), MSG_WAITALL) == (ssize_t)sizeof(hdr));
	assert(hdr[0] == function);
	assert(hdr[1] == size);
	assert(hdr[2] == 0);
	assert(recv(fd, buf, size, MSG_WAITALL) == (ssize_t)size);
	assert(memcmp(buf, data, size) == 0);
}

int main(void)
{
	static char data[MAX_DATA_BUF];
	int sndbuf;
	socklen_t len = sizeof(sndbuf);
	int fds[2];
	int ret;
	int i;

	/* The largest response that libselinux accepts. */
	memset(data, 'x', sizeof(data) - 1);

	/* A send_response() that blocks ends the test with SIGALRM. */
	alarm(30);

	/* A client that reads its responses can keep sending requests. */
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	assert(send_response(fds[0], SETRANS_INIT, NULL, 0) == 0);
	read_response(fds[1], SETRANS_INIT, "");
	for (i = 0; i < 1000; i++) {
		ret = send_response(fds[0], RAW_TO_TRANS_CONTEXT, data, 0);
		assert(ret == 0);
		read_response(fds[1], RAW_TO_TRANS_CONTEXT, data);
	}
	close(fds[0]);
	close(fds[1]);

	/*
	 * A client that never reads them is answered until its responses
	 * fill the socket buffer. The next one must fail, so that the
	 * connection is dropped, rather than wait for the client.
	 */
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	assert(getsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, &len) == 0);
	ret = send_response(fds[0], RAW_TO_TRANS_CONTEXT, data, 0);
	assert(ret == 0);
	for (i = 0; i <= sndbuf / MAX_DATA_BUF && ret == 0; i++)
		ret = send_response(fds[0], RAW_TO_TRANS_CONTEXT, data, 0);
	assert(ret == -1);
	close(fds[0]);
	close(fds[1]);

	printf("PASS send response cases\n");
	return 0;
}
