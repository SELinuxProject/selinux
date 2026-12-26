#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <selinux/selinux.h>
#include "setrans_internal.h"

#define CTX(level) "system_u:object_r:etc_t:" level

int __wrap_access(const char *path, int mode);
int __real_access(const char *path, int mode);
int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len);
int __real_connect(int fd, const struct sockaddr *addr, socklen_t len);
int __wrap_clock_gettime(clockid_t clk, struct timespec *ts);

/* The fake mcstransd: its translations, and whether it is running. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned int generation, requests;
static int stopped;
static struct sockaddr_un server_addr;
static int server_fd;

/* The clock seen by libselinux. */
static time_t now_sec = 1000;
static long now_nsec;
static int clock_broken;

int __wrap_access(const char *path, int mode)
{
	if (!strcmp(path, SETRANS_UNIX_SOCKET))
		return 0;
	return __real_access(path, mode);
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
	const struct sockaddr_un *un = (const struct sockaddr_un *)addr;

	if (addr->sa_family != AF_UNIX ||
	    strcmp(un->sun_path, SETRANS_UNIX_SOCKET))
		return __real_connect(fd, addr, len);
	if (stopped) {
		errno = ECONNREFUSED;
		return -1;
	}
	return __real_connect(fd, (const struct sockaddr *)&server_addr,
			      sizeof(server_addr));
}

int __wrap_clock_gettime(clockid_t clk, struct timespec *ts)
{
	assert(clk == CLOCK_MONOTONIC);
	if (clock_broken) {
		errno = EINVAL;
		return -1;
	}
	ts->tv_sec = now_sec;
	ts->tv_nsec = now_nsec;
	return 0;
}

static void read_all(int fd, void *buf, size_t len)
{
	char *p = buf;

	while (len) {
		ssize_t n = read(fd, p, len);

		assert(n > 0);
		p += n;
		len -= n;
	}
}

static const char *translate(uint32_t function, const char *in,
			     unsigned int gen)
{
	switch (function) {
	case TRANS_TO_RAW_CONTEXT:
		if (!strcmp(in, CTX("Unclassified")))
			return gen ? CTX("s3") : CTX("s1");
		if (gen && !strcmp(in, CTX("Restricted")))
			return CTX("s1");
		if (!strcmp(in, CTX("Secret")))
			return gen ? CTX("s5") : CTX("s4");
		break;
	case RAW_TO_TRANS_CONTEXT:
		if (!strcmp(in, CTX("s1")))
			return gen ? CTX("Restricted") : CTX("Unclassified");
		if (!strcmp(in, CTX("s4")))
			return gen ? CTX("TopSecret") : CTX("Secret");
		break;
	case RAW_CONTEXT_TO_COLOR:
		if (!strcmp(in, CTX("s1")))
			return gen ? "black yellow" : "black green";
		break;
	}
	return NULL;
}

static void *server(void *unused)
{
	(void)unused;
	for (;;) {
		uint32_t hdr[3], size;
		char data[2 * MAX_DATA_BUF];
		const char *out;
		int32_t ret_val;
		struct iovec resp[3];
		int fd = accept(server_fd, NULL, NULL);

		if (fd < 0)
			break;
		read_all(fd, hdr, sizeof(hdr));
		assert(hdr[1] && hdr[1] <= MAX_DATA_BUF);
		assert(hdr[2] && hdr[2] <= MAX_DATA_BUF);
		read_all(fd, data, hdr[1] + hdr[2]);
		assert(data[hdr[1] - 1] == '\0');

		pthread_mutex_lock(&lock);
		requests++;
		out = translate(hdr[0], data, generation);
		pthread_mutex_unlock(&lock);

		ret_val = out ? 0 : -1;
		if (!out)
			out = "";
		size = strlen(out) + 1;
		resp[0].iov_base = &hdr[0];
		resp[0].iov_len = sizeof(hdr[0]);
		resp[1].iov_base = &size;
		resp[1].iov_len = sizeof(size);
		resp[2].iov_base = &ret_val;
		resp[2].iov_len = sizeof(ret_val);
		assert(writev(fd, resp, 3) == (ssize_t)sizeof(hdr));
		assert(write(fd, out, size) == (ssize_t)size);
		close(fd);
	}
	return NULL;
}

static unsigned int request_count(void)
{
	unsigned int count;

	pthread_mutex_lock(&lock);
	count = requests;
	pthread_mutex_unlock(&lock);
	return count;
}

/* What a SIGHUP or a restart with a new setrans.conf does to mcstransd. */
static void reload(unsigned int gen)
{
	pthread_mutex_lock(&lock);
	generation = gen;
	pthread_mutex_unlock(&lock);
}

static unsigned int checks;

static void expect(int (*fn)(const char *, char **), const char *in,
		   const char *expected, unsigned int expected_requests)
{
	unsigned int before = request_count();
	char *out = NULL;
	int rc = fn(in, &out);

	if (expected) {
		assert(rc == 0 && out);
		if (strcmp(out, expected)) {
			fprintf(stderr, "%s: got %s, expected %s\n", in, out,
				expected);
			abort();
		}
	} else {
		assert(rc == -1 && !out);
	}
	freecon(out);
	assert(request_count() - before == expected_requests);
	checks++;
}

/* One API function against a reload of mcstransd. */
static void test_reload(int (*fn)(const char *, char **), const char *in,
			const char *old, const char *new)
{
	reload(0);
	now_sec++;
	now_nsec = 0;

	/* The result is cached for consecutive lookups. */
	expect(fn, in, old, 1);
	expect(fn, in, old, 0);
	now_nsec = 999999999;
	expect(fn, in, old, 0);

	/* It must not outlive a reload by more than the current second. */
	reload(1);
	now_sec++;
	now_nsec = 0;
	expect(fn, in, new, 1);
	expect(fn, in, new, 0);

	/* The same holds long after the entry was stored. */
	reload(0);
	now_sec += 3600;
	expect(fn, in, old, 1);
	expect(fn, in, old, 0);

	/* Without a clock nothing can be said about the age of an entry. */
	reload(1);
	clock_broken = 1;
	expect(fn, in, new, 1);
	expect(fn, in, new, 1);
	clock_broken = 0;
	now_sec++;
	expect(fn, in, new, 1);
	expect(fn, in, new, 0);
}

/* The untranslated fallback must not outlive an outage of mcstransd. */
static void test_outage(int (*fn)(const char *, char **), const char *in,
			const char *translated)
{
	reload(0);
	now_sec++;
	stopped = 1;
	expect(fn, in, in, 0);
	expect(fn, in, in, 0);

	stopped = 0;
	now_sec++;
	expect(fn, in, translated, 1);
	expect(fn, in, translated, 0);
}

/*
 * The two directions are cached separately: a label read back after a
 * reload must still resolve to the level it came from.
 */
static void test_round_trip(void)
{
	char *trans = NULL;

	reload(0);
	now_sec++;
	expect(selinux_raw_to_trans_context, CTX("s1"), CTX("Unclassified"), 1);
	expect(selinux_trans_to_raw_context, CTX("Unclassified"), CTX("s1"), 1);
	expect(selinux_trans_to_raw_context, CTX("Secret"), CTX("s4"), 1);

	reload(1);
	now_sec++;
	assert(selinux_raw_to_trans_context(CTX("s1"), &trans) == 0);
	expect(selinux_trans_to_raw_context, trans, CTX("s1"), 1);
	freecon(trans);
}

int main(void)
{
	char dir[] = "/tmp/selinux-setrans-cache-XXXXXX";
	pthread_t thread;

	assert(mkdtemp(dir));
	server_addr.sun_family = AF_UNIX;
	snprintf(server_addr.sun_path, sizeof(server_addr.sun_path),
		 "%s/.setrans-unix", dir);
	server_fd = socket(AF_UNIX, SOCK_STREAM, 0);
	assert(server_fd >= 0);
	assert(bind(server_fd, (struct sockaddr *)&server_addr,
		    sizeof(server_addr)) == 0);
	assert(listen(server_fd, 1) == 0);
	assert(pthread_create(&thread, NULL, server, NULL) == 0);

	test_reload(selinux_trans_to_raw_context, CTX("Unclassified"),
		    CTX("s1"), CTX("s3"));
	test_reload(selinux_raw_to_trans_context, CTX("s1"),
		    CTX("Unclassified"), CTX("Restricted"));
	test_reload(selinux_raw_context_to_color, CTX("s1"), "black green",
		    "black yellow");

	test_outage(selinux_trans_to_raw_context, CTX("Secret"), CTX("s4"));
	test_outage(selinux_raw_to_trans_context, CTX("s4"), CTX("Secret"));

	test_round_trip();

	/* A failed color lookup is an error and is not cached. */
	now_sec++;
	expect(selinux_raw_context_to_color, CTX("s9"), NULL, 1);
	expect(selinux_raw_context_to_color, CTX("s9"), NULL, 1);

	assert(shutdown(server_fd, SHUT_RDWR) == 0);
	assert(pthread_join(thread, NULL) == 0);
	assert(close(server_fd) == 0);
	assert(unlink(server_addr.sun_path) == 0 && rmdir(dir) == 0);
	printf("setrans-cache: %u checks passed\n", checks);
	return 0;
}
