/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/magic.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>

#define DIGEST_LEN 20

static struct entry {
	ino_t ino;
	char context[64];
	unsigned char hash[DIGEST_LEN];
	bool labeled, hashed;
} entries[16];
static unsigned nentries, lookups;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

int __wrap_statfs(const char *path, struct statfs *buf);
int __wrap_statfs64(const char *path, struct statfs64 *buf);
int __wrap_fstatfs(int fd, struct statfs *buf);
int __wrap_fstatfs64(int fd, struct statfs64 *buf);
int __wrap_getfilecon_raw(const char *path, char **context);
int __wrap_lgetfilecon_raw(const char *path, char **context);
int __wrap_setfilecon_raw(const char *path, const char *context);
int __wrap_lsetfilecon_raw(const char *path, const char *context);
ssize_t __wrap_getxattr(const char *path, const char *name, void *value,
			size_t size);
ssize_t __wrap_fgetxattr(int fd, const char *name, void *value, size_t size);
int __wrap_fsetxattr(int fd, const char *name, const void *value, size_t size,
		     int flags);
int __wrap_fremovexattr(int fd, const char *name);

/* Keep digest coverage even when the temporary directory is on tmpfs. */
static bool is_tmpfs(unsigned long type)
{
	return type == TMPFS_MAGIC || type == RAMFS_MAGIC;
}

int __real_statfs(const char *path, struct statfs *buf);
int __wrap_statfs(const char *path, struct statfs *buf)
{
	int rc = __real_statfs(path, buf);
	if (!rc && is_tmpfs(buf->f_type))
		buf->f_type = EXT4_SUPER_MAGIC;
	return rc;
}
int __real_statfs64(const char *path, struct statfs64 *buf);
int __wrap_statfs64(const char *path, struct statfs64 *buf)
{
	int rc = __real_statfs64(path, buf);
	if (!rc && is_tmpfs(buf->f_type))
		buf->f_type = EXT4_SUPER_MAGIC;
	return rc;
}
int __real_fstatfs(int fd, struct statfs *buf);
int __wrap_fstatfs(int fd, struct statfs *buf)
{
	int rc = __real_fstatfs(fd, buf);
	if (!rc && is_tmpfs(buf->f_type))
		buf->f_type = EXT4_SUPER_MAGIC;
	return rc;
}
int __real_fstatfs64(int fd, struct statfs64 *buf);
int __wrap_fstatfs64(int fd, struct statfs64 *buf)
{
	int rc = __real_fstatfs64(fd, buf);
	if (!rc && is_tmpfs(buf->f_type))
		buf->f_type = EXT4_SUPER_MAGIC;
	return rc;
}

/* Labels and digests are kept per inode; the caller holds the lock. */
static struct entry *find_entry(ino_t ino, bool create)
{
	for (unsigned i = 0; i < nentries; i++) {
		if (entries[i].ino == ino)
			return &entries[i];
	}
	if (!create)
		return NULL;
	assert(nentries < sizeof(entries) / sizeof(entries[0]));
	entries[nentries].ino = ino;
	return &entries[nentries++];
}

static ino_t path_ino(const char *path, bool follow)
{
	struct stat sb;
	assert((follow ? stat(path, &sb) : lstat(path, &sb)) == 0);
	return sb.st_ino;
}

static int get_label(const char *path, bool follow, char **context)
{
	ino_t ino = path_ino(path, follow);
	struct entry *e;
	assert(pthread_mutex_lock(&lock) == 0);
	lookups++;
	e = find_entry(ino, false);
	*context = e && e->labeled ? strdup(e->context) : NULL;
	assert(!e || !e->labeled || *context);
	assert(pthread_mutex_unlock(&lock) == 0);
	if (*context)
		return strlen(*context) + 1;
	errno = ENODATA;
	return -1;
}

static int set_label(const char *path, bool follow, const char *context)
{
	ino_t ino = path_ino(path, follow);
	struct entry *e;
	assert(pthread_mutex_lock(&lock) == 0);
	e = find_entry(ino, true);
	assert(strlen(context) < sizeof(e->context));
	strcpy(e->context, context);
	e->labeled = true;
	assert(pthread_mutex_unlock(&lock) == 0);
	return 0;
}

int __wrap_getfilecon_raw(const char *path, char **context)
{
	return get_label(path, true, context);
}
int __wrap_lgetfilecon_raw(const char *path, char **context)
{
	return get_label(path, false, context);
}
int __wrap_setfilecon_raw(const char *path, const char *context)
{
	return set_label(path, true, context);
}
int __wrap_lsetfilecon_raw(const char *path, const char *context)
{
	return set_label(path, false, context);
}

ssize_t __wrap_getxattr(const char *path, const char *name, void *value,
			size_t size)
{
	ino_t ino = path_ino(path, true);
	struct entry *e;
	bool found;
	assert(!strcmp(name, "security.sehash") && size >= DIGEST_LEN);
	assert(pthread_mutex_lock(&lock) == 0);
	e = find_entry(ino, false);
	found = e && e->hashed;
	if (found)
		memcpy(value, e->hash, DIGEST_LEN);
	assert(pthread_mutex_unlock(&lock) == 0);
	if (found)
		return DIGEST_LEN;
	errno = ENODATA;
	return -1;
}

/* selinux_restorecon_xattr(3) reads the digest through a descriptor. */
ssize_t __wrap_fgetxattr(int fd, const char *name, void *value, size_t size)
{
	struct stat sb;
	struct entry *e;
	bool found;
	assert(!strcmp(name, "security.sehash") && size >= DIGEST_LEN);
	assert(fstat(fd, &sb) == 0);
	assert(pthread_mutex_lock(&lock) == 0);
	e = find_entry(sb.st_ino, false);
	found = e && e->hashed;
	if (found)
		memcpy(value, e->hash, DIGEST_LEN);
	assert(pthread_mutex_unlock(&lock) == 0);
	if (found)
		return DIGEST_LEN;
	errno = ENODATA;
	return -1;
}

int __wrap_fsetxattr(int fd, const char *name, const void *value, size_t size,
		     int flags)
{
	struct stat sb;
	struct entry *e;
	(void)flags;
	assert(!strcmp(name, "security.sehash") && size == DIGEST_LEN);
	assert(fstat(fd, &sb) == 0);
	assert(pthread_mutex_lock(&lock) == 0);
	e = find_entry(sb.st_ino, true);
	memcpy(e->hash, value, DIGEST_LEN);
	e->hashed = true;
	assert(pthread_mutex_unlock(&lock) == 0);
	return 0;
}

int __wrap_fremovexattr(int fd, const char *name)
{
	struct stat sb;
	struct entry *e;
	bool found;
	assert(!strcmp(name, "security.sehash"));
	assert(fstat(fd, &sb) == 0);
	assert(pthread_mutex_lock(&lock) == 0);
	e = find_entry(sb.st_ino, false);
	found = e && e->hashed;
	if (found)
		e->hashed = false;
	assert(pthread_mutex_unlock(&lock) == 0);
	if (found)
		return 0;
	errno = ENODATA;
	return -1;
}

static bool has_label(const char *path, const char *type)
{
	struct entry *e = find_entry(path_ino(path, false), false);
	return e && e->labeled && strstr(e->context, type);
}

/* The stored digest must be the one of the path looked up for the label. */
static bool has_digest(struct selabel_handle *h, const char *path,
		       const char *lookup_path)
{
	struct entry *e = find_entry(path_ino(path, false), false);
	uint8_t expected[DIGEST_LEN];
	assert(selabel_hash_all_partial_matches(h, lookup_path, expected));
	return e && e->hashed && !memcmp(e->hash, expected, DIGEST_LEN);
}

static struct selabel_handle *set_spec(const char *fc, const char *srv_type)
{
	struct selinux_opt opts[] = { { SELABEL_OPT_PATH, fc },
				      { SELABEL_OPT_DIGEST, "1" } };
	struct selabel_handle *h;
	FILE *fp = fopen(fc, "we");
	assert(fp);
	fprintf(fp, "/.* system_u:object_r:default_t:s0\n");
	fprintf(fp, "/srv(/.*)? system_u:object_r:%s:s0\n", srv_type);
	assert(fclose(fp) == 0);
	h = selabel_open(SELABEL_CTX_FILE, opts, 2);
	assert(h);
	/* selinux_restorecon_set_sehandle() closes the previous handle. */
	selinux_restorecon_set_sehandle(h);
	return h;
}

static void run(size_t threads)
{
	char tmp[] = "/tmp/restorecon-alt-rootpath-XXXXXX", image[512],
	     srv[512], file[512], outside[512], fc[512];
	unsigned flags = SELINUX_RESTORECON_RECURSE |
			 SELINUX_RESTORECON_IGNORE_MOUNTS |
			 SELINUX_RESTORECON_SET_SPECFILE_CTX;
	unsigned xattr_flags = SELINUX_RESTORECON_XATTR_RECURSE |
			       SELINUX_RESTORECON_XATTR_IGNORE_MOUNTS;
	struct dir_xattr **xattr_list, *xattr, *next;
	struct selabel_handle *h;
	unsigned before, matches;
	int fd;

	assert(mkdtemp(tmp));
	snprintf(image, sizeof(image), "%s/image", tmp);
	snprintf(srv, sizeof(srv), "%s/image/srv", tmp);
	snprintf(file, sizeof(file), "%s/image/srv/file", tmp);
	snprintf(outside, sizeof(outside), "%s/o", tmp);
	snprintf(fc, sizeof(fc), "%s/file_contexts", tmp);
	assert(mkdir(image, 0700) == 0 && mkdir(srv, 0700) == 0);
	assert(mkdir(outside, 0700) == 0);
	fd = open(file, O_CREAT | O_EXCL | O_WRONLY, 0600);
	assert(fd >= 0 && close(fd) == 0);
	assert(selinux_restorecon_set_alt_rootpath(image) == 0);

	/* Labels and digests are those of the paths below the alt root. */
	h = set_spec(fc, "old_t");
	assert(selinux_restorecon_parallel(image, flags, threads) == 0);
	assert(has_label(image, ":default_t:"));
	assert(has_label(srv, ":old_t:") && has_label(file, ":old_t:"));
	assert(has_digest(h, image, "/") && has_digest(h, srv, "/srv"));

	/* An unchanged specification still skips the tree ... */
	before = lookups;
	assert(selinux_restorecon_parallel(image, flags, threads) == 0);
	assert(lookups == before);

	/* ... and selinux_restorecon_xattr(3) agrees on the digests. */
	xattr_list = NULL;
	assert(selinux_restorecon_xattr(image, xattr_flags, &xattr_list) == 0);
	assert(xattr_list);
	matches = 0;
	for (xattr = *xattr_list; xattr; xattr = next) {
		next = xattr->next;
		assert(!strcmp(xattr->directory, image) ||
		       !strcmp(xattr->directory, srv));
		assert(xattr->result == MATCH);
		matches++;
		free(xattr->directory);
		free(xattr->digest);
		free(xattr);
	}
	assert(matches == 2);

	/* A changed entry below the alt root must relabel the tree. */
	h = set_spec(fc, "new_t");
	assert(selinux_restorecon_parallel(image, flags, threads) == 0);
	assert(has_label(image, ":default_t:"));
	assert(has_label(srv, ":new_t:") && has_label(file, ":new_t:"));
	assert(has_digest(h, image, "/") && has_digest(h, srv, "/srv"));

	/* A directory outside of the alt root is rejected without a digest. */
	assert(selinux_restorecon_parallel(outside, flags, threads) == -1);
	assert(!find_entry(path_ino(outside, false), false));
	xattr_list = NULL;
	errno = 0;
	assert(selinux_restorecon_xattr(outside, xattr_flags, &xattr_list) ==
	       -1);
	assert(errno == EINVAL && !xattr_list);

	selinux_restorecon_set_sehandle(NULL);
	assert(unlink(file) == 0 && rmdir(srv) == 0 && rmdir(image) == 0);
	assert(rmdir(outside) == 0 && unlink(fc) == 0 && rmdir(tmp) == 0);
}

int main(void)
{
	const size_t threads[] = { 1, 2, 8 };
	unsigned cases = 0;
	for (unsigned t = 0; t < sizeof(threads) / sizeof(threads[0]); t++) {
		pid_t pid;
		int status;
		fflush(NULL);
		pid = fork();
		assert(pid >= 0);
		if (!pid) {
			alarm(20);
			run(threads[t]);
			_exit(0);
		}
		assert(waitpid(pid, &status, 0) == pid);
		assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		cases++;
	}
	printf("restorecon-alt-rootpath: %u cases passed\n", cases);
	return 0;
}
