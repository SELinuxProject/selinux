/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>
#include <selinux/selinux.h>

#define DELETE                                         \
	(SELINUX_RESTORECON_XATTR_DELETE_ALL_DIGESTS | \
	 SELINUX_RESTORECON_XATTR_IGNORE_MOUNTS)
#define RECURSE (DELETE | SELINUX_RESTORECON_XATTR_RECURSE)

enum {
	NO_SWAP,
	/* After fts(3) has reported the directory, before it is used. */
	SWAP_BEFORE_USE,
	/* While the directory is used, before fts(3) reads it. */
	SWAP_BEFORE_DESCENT,
	SYMLINK_PATH,
	SYMLINK_IN_PATH,
	NCASES,
};

/*
 * Setting security.sehash needs privilege, so the directories that carry a
 * digest are kept here and the xattr calls below answer from this table.
 */
static struct {
	dev_t dev;
	ino_t ino;
} digests[4];
static unsigned int ndigests;

static char tree[PATH_MAX], dir[PATH_MAX], victim[PATH_MAX], data[PATH_MAX];
static struct stat dir_sb;
static int swap_at;
static bool swapped;

static int find_digest(const struct stat *sb)
{
	for (unsigned int i = 0; i < ndigests; i++)
		if (digests[i].dev == sb->st_dev &&
		    digests[i].ino == sb->st_ino)
			return i;
	return -1;
}

static bool has_digest(const char *path)
{
	struct stat sb;

	assert(stat(path, &sb) == 0);
	return find_digest(&sb) >= 0;
}

static void make_dir(const char *path)
{
	struct stat sb;

	assert(mkdir(path, 0700) == 0 && stat(path, &sb) == 0);
	assert(ndigests < sizeof(digests) / sizeof(digests[0]));
	digests[ndigests].dev = sb.st_dev;
	digests[ndigests++].ino = sb.st_ino;
}

static ssize_t get_digest(const struct stat *sb, const char *name, void *value,
			  size_t size)
{
	assert(!strcmp(name, "security.sehash"));
	if (find_digest(sb) < 0) {
		errno = ENODATA;
		return -1;
	}
	assert(size >= 20);
	memset(value, 0x5a, 20);
	return 20;
}

static int remove_digest(const struct stat *sb, const char *name)
{
	int i = find_digest(sb);

	assert(!strcmp(name, "security.sehash"));
	if (i < 0) {
		errno = ENODATA;
		return -1;
	}
	digests[i] = digests[--ndigests];
	return 0;
}

/* What the owner of the directory can do at any time during the walk. */
static void swap_dir(int when)
{
	if (swap_at != when || swapped)
		return;
	/* Its digest goes with it, unless the directory is held open. */
	if (when == SWAP_BEFORE_USE)
		assert(remove_digest(&dir_sb, "security.sehash") == 0);
	assert(rmdir(dir) == 0 && symlink(victim, dir) == 0);
	swapped = true;
}

ssize_t __wrap_getxattr(const char *path, const char *name, void *value,
			size_t size);
ssize_t __wrap_fgetxattr(int fd, const char *name, void *value, size_t size);
int __wrap_removexattr(const char *path, const char *name);
int __wrap_fremovexattr(int fd, const char *name);

/* By path, the digest is that of whatever a symlink leads to. */
ssize_t __wrap_getxattr(const char *path, const char *name, void *value,
			size_t size)
{
	struct stat sb;

	if (!strcmp(path, dir))
		swap_dir(SWAP_BEFORE_DESCENT);
	if (stat(path, &sb) < 0)
		return -1;
	return get_digest(&sb, name, value, size);
}

int __wrap_removexattr(const char *path, const char *name)
{
	struct stat sb;

	if (stat(path, &sb) < 0)
		return -1;
	return remove_digest(&sb, name);
}

ssize_t __wrap_fgetxattr(int fd, const char *name, void *value, size_t size)
{
	struct stat sb;

	assert(fstat(fd, &sb) == 0);
	if (sb.st_dev == dir_sb.st_dev && sb.st_ino == dir_sb.st_ino)
		swap_dir(SWAP_BEFORE_DESCENT);
	return get_digest(&sb, name, value, size);
}

int __wrap_fremovexattr(int fd, const char *name)
{
	struct stat sb;

	assert(fstat(fd, &sb) == 0);
	return remove_digest(&sb, name);
}

/*
 * Digests are not looked for on tmpfs, where the temporary directory may be.
 * selinux_restorecon_xattr(3) calls this for each directory fts(3) reports.
 */
#define WRAP_STATFS(name, type)                                \
	int __real_##name(const char *path, struct type *buf); \
	int __wrap_##name(const char *path, struct type *buf); \
	int __wrap_##name(const char *path, struct type *buf)  \
	{                                                      \
		int rc = __real_##name(path, buf);             \
		if (!rc)                                       \
			buf->f_type = 0xef53;                  \
		if (!strcmp(path, dir))                        \
			swap_dir(SWAP_BEFORE_USE);             \
		return rc;                                     \
	}
WRAP_STATFS(statfs, statfs)
WRAP_STATFS(statfs64, statfs64)

static int quiet_log(int type, const char *fmt, ...)
{
	(void)type;
	(void)fmt;
	return 0;
}

/* Frees the list and returns the number of directories named in it. */
static unsigned int check_list(struct dir_xattr **list)
{
	struct dir_xattr *entry = list ? *list : NULL, *next;
	unsigned int count = 0;

	for (; entry; entry = next) {
		next = entry->next;
		assert(entry->result == DELETED_NOMATCH);
		assert(!strcmp(entry->directory, tree) ||
		       !strcmp(entry->directory, dir));
		free(entry->directory);
		free(entry->digest);
		free(entry);
		count++;
	}
	return count;
}

static void run_case(int mode)
{
	char template[] = "/tmp/restorecon-xattr-symlink-XXXXXX";
	char base[PATH_MAX], fc[PATH_MAX + 8], link[PATH_MAX + 8],
		below[PATH_MAX + 16];
	struct dir_xattr **list = NULL;
	union selinux_callback cb = { .func_log = quiet_log };
	struct selabel_handle *handle;
	struct selinux_opt option = { SELABEL_OPT_PATH, fc };
	FILE *fp;

	alarm(15);
	assert(mkdtemp(template) && realpath(template, base));
	assert(snprintf(tree, sizeof(tree), "%s/tree", base) > 0);
	assert(snprintf(dir, sizeof(dir), "%s/dir", tree) > 0);
	assert(snprintf(victim, sizeof(victim), "%s/victim", base) > 0);
	assert(snprintf(data, sizeof(data), "%s/data", victim) > 0);
	assert(snprintf(link, sizeof(link), "%s/link", base) > 0);
	assert(snprintf(below, sizeof(below), "%s/data", link) > 0);
	assert(snprintf(fc, sizeof(fc), "%s/fc", base) > 0);
	make_dir(tree);
	make_dir(dir);
	make_dir(victim);
	make_dir(data);
	assert(stat(dir, &dir_sb) == 0);
	assert(symlink(victim, link) == 0);

	fp = fopen(fc, "w");
	assert(fp);
	assert(fprintf(fp, "%s(/.*)? system_u:object_r:test_t:s0\n", base) > 0);
	assert(fclose(fp) == 0);
	handle = selabel_open(SELABEL_CTX_FILE, &option, 1);
	assert(handle);
	selinux_restorecon_set_sehandle(handle);
	selinux_set_callback(SELINUX_CB_LOG, cb);

	swap_at = mode;
	switch (mode) {
	case NO_SWAP:
		assert(selinux_restorecon_xattr(tree, RECURSE, &list) == 0);
		assert(!swapped && check_list(list) == 2 && ndigests == 2);
		break;
	case SWAP_BEFORE_USE:
		/* The link is neither used nor entered. */
		assert(selinux_restorecon_xattr(tree, RECURSE, &list) == 0);
		assert(swapped && check_list(list) == 1 && ndigests == 2);
		break;
	case SWAP_BEFORE_DESCENT:
		/* fts(3) enters the link, but nothing below it is used. */
		assert(selinux_restorecon_xattr(tree, RECURSE, &list) == 0);
		assert(swapped && check_list(list) == 2 && ndigests == 2);
		break;
	case SYMLINK_PATH:
		assert(selinux_restorecon_xattr(link, DELETE, &list) == 0);
		assert(selinux_restorecon_xattr(link, RECURSE, &list) == 0);
		assert(check_list(list) == 0 && ndigests == 4);
		break;
	case SYMLINK_IN_PATH:
		errno = 0;
		assert(selinux_restorecon_xattr(below, DELETE, &list) == -1);
		assert(errno == ELOOP);
		errno = 0;
		assert(selinux_restorecon_xattr(below, RECURSE, &list) == -1);
		assert(errno == ELOOP);
		assert(check_list(list) == 0 && ndigests == 4);
		break;
	}
	/* Digests of directories outside the named tree are never removed. */
	assert(has_digest(victim) && has_digest(data));

	selinux_restorecon_set_sehandle(NULL);
	assert((swapped ? unlink(dir) : rmdir(dir)) == 0 && rmdir(tree) == 0);
	assert(unlink(link) == 0 && rmdir(data) == 0 && rmdir(victim) == 0);
	assert(unlink(fc) == 0 && rmdir(base) == 0);
}

int main(void)
{
	unsigned int cases = 0;

	for (int mode = 0; mode < NCASES; mode++) {
		pid_t pid = fork();
		int status;

		assert(pid >= 0);
		if (!pid) {
			run_case(mode);
			_exit(0);
		}
		assert(waitpid(pid, &status, 0) == pid);
		assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		cases++;
	}
	printf("Restorecon xattr symlinks: %u cases passed.\n", cases);
	return 0;
}
