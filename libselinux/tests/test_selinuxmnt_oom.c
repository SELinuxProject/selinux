#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statvfs.h>
#include <sys/vfs.h>
#include <unistd.h>
#include <selinux/selinux.h>

#include "policy.h"

/* Allocation fails from the start, i.e. while the library constructor runs. */
static bool fail_strdup = true;
static char *heap_copy;
static unsigned int faults, released, bad_frees;

char *__real_strdup(const char *text);
char *__wrap_strdup(const char *text);
char *__wrap_strdup(const char *text)
{
	if (fail_strdup) {
		faults++;
		errno = ENOMEM;
		return NULL;
	}
	heap_copy = __real_strdup(text);
	return heap_copy;
}

void __real_free(void *ptr);
void __wrap_free(void *ptr);
void __wrap_free(void *ptr)
{
	if (ptr && ptr == heap_copy) {
		released++;
		heap_copy = NULL;
	} else if (ptr && ptr == selinux_mnt) {
		/* Not obtained from strdup(): must not reach free(). */
		bad_frees++;
		return;
	}
	__real_free(ptr);
}

/* Present a read/write selinuxfs at the default mount point. */
int __real_statfs(const char *path, struct statfs *buf);
int __wrap_statfs(const char *path, struct statfs *buf);
int __wrap_statfs(const char *path, struct statfs *buf)
{
	if (strcmp(path, SELINUXMNT))
		return __real_statfs(path, buf);
	memset(buf, 0, sizeof(*buf));
	buf->f_type = SELINUX_MAGIC;
	return 0;
}

int __real_statfs64(const char *path, struct statfs64 *buf);
int __wrap_statfs64(const char *path, struct statfs64 *buf);
int __wrap_statfs64(const char *path, struct statfs64 *buf)
{
	if (strcmp(path, SELINUXMNT))
		return __real_statfs64(path, buf);
	memset(buf, 0, sizeof(*buf));
	buf->f_type = SELINUX_MAGIC;
	return 0;
}

int __real_statvfs(const char *path, struct statvfs *buf);
int __wrap_statvfs(const char *path, struct statvfs *buf);
int __wrap_statvfs(const char *path, struct statvfs *buf)
{
	if (strcmp(path, SELINUXMNT))
		return __real_statvfs(path, buf);
	memset(buf, 0, sizeof(*buf));
	return 0;
}

int __real_statvfs64(const char *path, struct statvfs64 *buf);
int __wrap_statvfs64(const char *path, struct statvfs64 *buf);
int __wrap_statvfs64(const char *path, struct statvfs64 *buf)
{
	if (strcmp(path, SELINUXMNT))
		return __real_statvfs64(path, buf);
	memset(buf, 0, sizeof(*buf));
	return 0;
}

/* Present an SELinux configuration file, whatever the host has. */
int __real_access(const char *path, int mode);
int __wrap_access(const char *path, int mode);
int __wrap_access(const char *path, int mode)
{
	size_t len = strlen(path);

	if (len >= 7 && !strcmp(path + len - 7, "/config"))
		return 0;
	return __real_access(path, mode);
}

static void check_default(void)
{
	assert(selinux_mnt && !strcmp(selinux_mnt, SELINUXMNT));
	assert(is_selinux_enabled() == 1);
}

static void check_unset(void)
{
	fini_selinuxmnt();
	assert(selinux_mnt == NULL);
	assert(is_selinux_enabled() == 0);
	assert(bad_frees == 0);
}

int main(void)
{
	char mnt[] = SELINUXMNT, other[] = "/tmp/selinuxfs";
	unsigned int cases = 0;

	/*
	 * The constructor found selinuxfs while no memory was available:
	 * SELinux must not be reported as disabled.
	 */
	check_default();
	cases++;

	/* The same for a caller that sets the default mount point again. */
	check_unset();
	set_selinuxmnt(mnt);
	memset(mnt, 'x', sizeof(mnt) - 1);
	check_default();
	check_unset();
	assert(heap_copy == NULL && released == 0);
	cases++;

	/* Any other mount point is still copied, and released once. */
	fail_strdup = false;
	faults = 0;
	set_selinuxmnt(other);
	assert(faults == 0 && heap_copy && selinux_mnt == heap_copy);
	assert(selinux_mnt != other && !strcmp(selinux_mnt, other));
	check_unset();
	assert(heap_copy == NULL && released == 1);
	cases++;

	/* The default mount point remains usable afterwards. */
	set_selinuxmnt(SELINUXMNT);
	check_default();
	check_unset();
	cases++;

	printf("selinuxmnt-oom: %u cases passed\n", cases);
	return 0;
}
