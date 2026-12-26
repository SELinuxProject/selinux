/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>

/*
 * One directory per mount point: its real name, the way the kernel prints
 * that name in /proc/mounts, and whether the mount has the seclabel option.
 */
static const struct {
	const char *name;
	const char *escaped;
	bool seclabel;
} mounts[] = {
	{ "plain", "plain", false },
	{ "with space", "with\\040space", false },
	{ "with\ttab", "with\\011tab", false },
	{ "with\nnewline", "with\\012newline", false },
	{ "with\\backslash", "with\\134backslash", false },
	{ "labeled", "labeled", true },
	{ "labeled space", "labeled\\040space", true },
	/* An escaped backslash must not start a second escape sequence. */
	{ "literal escape", "literal\\040escape", true },
	{ "literal\\040escape", "literal\\134040escape", false },
};
#define NMOUNTS (sizeof(mounts) / sizeof(mounts[0]))

static ino_t dir_ino[NMOUNTS], file_ino[NMOUNTS];
static unsigned int dir_labels[NMOUNTS], file_labels[NMOUNTS];
static const char *fake_mounts;

/* Describe the mounts to the library without requiring mount privileges. */
#define WRAP_FOPEN(name)                                          \
	FILE *__real_##name(const char *path, const char *mode);  \
	FILE *__wrap_##name(const char *path, const char *mode);  \
	FILE *__wrap_##name(const char *path, const char *mode)   \
	{                                                         \
		if (fake_mounts && !strcmp(path, "/proc/mounts")) \
			path = fake_mounts;                       \
		return __real_##name(path, mode);                 \
	}
WRAP_FOPEN(fopen)
WRAP_FOPEN(fopen64)

/*
 * The kernel reports a change of the mount table to poll(): stand in for
 * that as well.
 */
static bool mounts_changed;
static unsigned int polled;
int __wrap_poll(struct pollfd *fds, nfds_t nfds, int timeout);
int __wrap_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
	assert(nfds == 1 && timeout == 0 && fds[0].events == POLLPRI);
	polled++;
	fds[0].revents = mounts_changed ? POLLERR | POLLPRI : 0;
	mounts_changed = false;
	return fds[0].revents ? 1 : 0;
}

int __wrap_is_selinux_enabled(void);
int __wrap_getfilecon_raw(const char *path, char **context);
int __wrap_lgetfilecon_raw(const char *path, char **context);

/* /proc/mounts is only consulted when SELinux is enabled. */
int __wrap_is_selinux_enabled(void)
{
	return 1;
}

int __wrap_getfilecon_raw(const char *path, char **context)
{
	struct stat sb;
	assert(stat(path, &sb) == 0);
	for (size_t i = 0; i < NMOUNTS; i++) {
		if (sb.st_ino == dir_ino[i])
			dir_labels[i]++;
		else if (sb.st_ino == file_ino[i])
			file_labels[i]++;
	}
	*context = NULL;
	errno = ENODATA;
	return -1;
}

int __wrap_lgetfilecon_raw(const char *path, char **context)
{
	return __wrap_getfilecon_raw(path, context);
}

/* Write the mount table: every directory but @unmounted is a mount point. */
static void write_mounts(const char *list, const char *root, size_t unmounted,
			 size_t no_seclabel)
{
	FILE *fp = fopen(list, "w");
	assert(fp);
	assert(fprintf(fp, "rootfs / rootfs rw,seclabel 0 0\n") > 0);
	for (size_t i = 0; i < NMOUNTS; i++) {
		bool seclabel = mounts[i].seclabel && i != no_seclabel;
		if (i == unmounted)
			continue;
		assert(fprintf(fp, "none %s/%s ramfs rw%s 0 0\n", root,
			       mounts[i].escaped,
			       seclabel ? ",seclabel" : "") > 0);
	}
	assert(fclose(fp) == 0);
}

/* Relabel the tree and check which directories and files were looked at. */
static void check(const char *root, const char *what, size_t unmounted,
		  size_t no_seclabel)
{
	unsigned int flags = SELINUX_RESTORECON_RECURSE |
			     SELINUX_RESTORECON_NOCHANGE |
			     SELINUX_RESTORECON_SET_SPECFILE_CTX;

	memset(dir_labels, 0, sizeof(dir_labels));
	memset(file_labels, 0, sizeof(file_labels));
	assert(selinux_restorecon(root, flags) == 0);
	for (size_t i = 0; i < NMOUNTS; i++) {
		unsigned int expected =
			(mounts[i].seclabel && i != no_seclabel) ||
					i == unmounted ?
				1 :
				0;
		if (dir_labels[i] != expected || file_labels[i] != expected)
			fprintf(stderr, "%s: mount point %s:\n", what,
				mounts[i].escaped);
		assert(dir_labels[i] == expected);
		assert(file_labels[i] == expected);
	}
}

int main(void)
{
	char template[] = "/tmp/restorecon-mounts-XXXXXX";
	char dir[NMOUNTS][PATH_MAX], file[NMOUNTS][PATH_MAX];
	char fc[PATH_MAX], list[PATH_MAX];
	struct stat sb;
	alarm(15);
	assert(mkdtemp(template));
	char *root = realpath(template, NULL);
	assert(root);
	assert(snprintf(fc, sizeof(fc), "%s.fc", root) > 0);
	assert(snprintf(list, sizeof(list), "%s.mounts", root) > 0);
	FILE *fp = fopen(fc, "w");
	assert(fp);
	assert(fprintf(fp, "%s(/.*)? system_u:object_r:test_t:s0\n", root) > 0);
	assert(fclose(fp) == 0);
	for (size_t i = 0; i < NMOUNTS; i++) {
		assert(snprintf(dir[i], sizeof(dir[i]), "%s/%s", root,
				mounts[i].name) > 0);
		assert(snprintf(file[i], sizeof(file[i]), "%s/%s/file", root,
				mounts[i].name) > 0);
		assert(mkdir(dir[i], 0700) == 0);
		int fd = open(file[i], O_CREAT | O_EXCL | O_WRONLY, 0600);
		assert(fd >= 0 && close(fd) == 0);
		assert(stat(dir[i], &sb) == 0);
		dir_ino[i] = sb.st_ino;
		assert(stat(file[i], &sb) == 0);
		file_ino[i] = sb.st_ino;
	}
	write_mounts(list, root, NMOUNTS, NMOUNTS);
	fake_mounts = list;
	struct selinux_opt option = { SELABEL_OPT_PATH, fc };
	struct selabel_handle *handle =
		selabel_open(SELABEL_CTX_FILE, &option, 1);
	assert(handle);
	selinux_restorecon_set_sehandle(handle);
	check(root, "first call", NMOUNTS, NMOUNTS);

	/*
	 * "plain" is unmounted and "labeled" is mounted again without
	 * seclabel.  The table is not read again before the kernel reports
	 * the change, and then only once.
	 */
	write_mounts(list, root, 0, 5);
	check(root, "no change reported", NMOUNTS, NMOUNTS);
	mounts_changed = true;
	check(root, "change reported", 0, 5);
	write_mounts(list, root, NMOUNTS, NMOUNTS);
	check(root, "no change reported again", 0, 5);
	/* one look at the mount table for each call */
	assert(polled == 4);

	/* what the caller excluded stays excluded */
	const char *excluded[] = { dir[6], NULL };
	selinux_restorecon_set_exclude_list(excluded);
	mounts_changed = true;
	memset(dir_labels, 0, sizeof(dir_labels));
	assert(selinux_restorecon(root, SELINUX_RESTORECON_RECURSE |
						SELINUX_RESTORECON_NOCHANGE) ==
	       0);
	assert(dir_labels[0] == 0 && dir_labels[5] == 1 && dir_labels[6] == 0);

	for (size_t i = 0; i < NMOUNTS; i++)
		assert(unlink(file[i]) == 0 && rmdir(dir[i]) == 0);
	assert(rmdir(root) == 0 && unlink(fc) == 0 && unlink(list) == 0);
	selinux_restorecon_set_sehandle(NULL);
	free(root);
	printf("Restorecon mount exclusions: %zu mount points and 2 reported changes of the mount table passed.\n",
	       NMOUNTS);
	return 0;
}
