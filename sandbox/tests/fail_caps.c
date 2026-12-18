/*
 * Preloaded into seunshare by test_seunshare_signals.py: seunshare itself
 * fails to drop its capabilities. The helpers that it forks and the
 * processes in the PID namespace of the sandbox do not.
 */
#define _GNU_SOURCE
#include <cap-ng.h>
#include <dlfcn.h>
#include <string.h>
#include <unistd.h>

static char seunshare_ns[64];
static pid_t seunshare_pid;

static void pid_namespace(char *buf, size_t size)
{
	ssize_t len = readlink("/proc/self/ns/pid", buf, size - 1);

	buf[len > 0 ? len : 0] = '\0';
}

__attribute__((constructor)) static void init(void)
{
	pid_namespace(seunshare_ns, sizeof(seunshare_ns));
	seunshare_pid = getpid();
}

int capng_apply(capng_select_t set)
{
	int (*real)(capng_select_t) =
		(int (*)(capng_select_t))dlsym(RTLD_NEXT, "capng_apply");
	char ns[64];

	pid_namespace(ns, sizeof(ns));
	if (ns[0] && !strcmp(ns, seunshare_ns) && getpid() == seunshare_pid)
		return -1;
	return real(set);
}
