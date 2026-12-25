/* SPDX-License-Identifier: CC0-1.0 */
/*
 * A directory carries the digest of the specifications that its tree was
 * last relabeled with. A relabel with other specifications that fails must
 * not leave that digest behind: a later run with the earlier specifications
 * would find it matching and skip a tree that is only partly relabeled.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>

#define DIGEST_SIZE 20
#define FLAGS                                                            \
	(SELINUX_RESTORECON_RECURSE | SELINUX_RESTORECON_IGNORE_MOUNTS | \
	 SELINUX_RESTORECON_SET_SPECFILE_CTX)

/* the digest of the one directory of the test, and the label of its file */
static unsigned char digest[DIGEST_SIZE];
static bool stored;
static char label[128];

static bool fail_relabel;
static int fail_get, fail_set, fail_remove;
static unsigned int attempts, reads, writes, removals;

int __wrap_getfilecon_raw(const char *path, char **context);
int __wrap_setfilecon_raw(const char *path, const char *context);
ssize_t __wrap_getxattr(const char *path, const char *name, void *value,
			size_t size);
int __wrap_fsetxattr(int fd, const char *name, const void *value, size_t size,
		     int flags);
int __wrap_fremovexattr(int fd, const char *name);
int __real_fstatfs(int fd, struct statfs *buf);
int __wrap_fstatfs(int fd, struct statfs *buf);
int __real_fstatfs64(int fd, struct statfs64 *buf);
int __wrap_fstatfs64(int fd, struct statfs64 *buf);

/* Digests are not kept on tmpfs: have the temporary directory pass as ext4. */
int __wrap_fstatfs(int fd, struct statfs *buf)
{
	int rc = __real_fstatfs(fd, buf);
	if (!rc)
		buf->f_type = 0xef53;
	return rc;
}

int __wrap_fstatfs64(int fd, struct statfs64 *buf)
{
	int rc = __real_fstatfs64(fd, buf);
	if (!rc)
		buf->f_type = 0xef53;
	return rc;
}

int __wrap_getfilecon_raw(const char *path, char **context)
{
	(void)path;
	*context = NULL;
	errno = ENODATA;
	return -1;
}

int __wrap_setfilecon_raw(const char *path, const char *context)
{
	struct stat st;

	assert(stat(path, &st) == 0);
	if (!S_ISREG(st.st_mode))
		return 0;
	attempts++;
	if (fail_relabel) {
		errno = EACCES;
		return -1;
	}
	assert(strlen(context) < sizeof(label));
	strcpy(label, context);
	return 0;
}

ssize_t __wrap_getxattr(const char *path, const char *name, void *value,
			size_t size)
{
	(void)path;
	assert(!strcmp(name, "security.sehash"));
	reads++;
	if (fail_get) {
		errno = fail_get;
		return -1;
	}
	if (!stored) {
		errno = ENODATA;
		return -1;
	}
	assert(size >= sizeof(digest));
	memcpy(value, digest, sizeof(digest));
	return sizeof(digest);
}

int __wrap_fsetxattr(int fd, const char *name, const void *value, size_t size,
		     int flags)
{
	(void)fd;
	(void)flags;
	assert(!strcmp(name, "security.sehash"));
	assert(size == sizeof(digest));
	if (fail_set) {
		errno = fail_set;
		return -1;
	}
	memcpy(digest, value, size);
	stored = true;
	writes++;
	return 0;
}

int __wrap_fremovexattr(int fd, const char *name)
{
	(void)fd;
	assert(!strcmp(name, "security.sehash"));
	removals++;
	if (fail_remove) {
		errno = fail_remove;
		return -1;
	}
	if (!stored) {
		errno = ENODATA;
		return -1;
	}
	stored = false;
	return 0;
}

static char root[] = "/tmp/restorecon-stale-digest-XXXXXX";
static unsigned int checks, failed;

/* Relabel the directory with the specifications of the file. */
static int relabel(const char *fc, unsigned int extra)
{
	struct selinux_opt options[] = { { SELABEL_OPT_PATH, fc },
					 { SELABEL_OPT_DIGEST, (char *)1 } };
	struct selabel_handle *handle;
	int rc, saved_errno;

	handle = selabel_open(SELABEL_CTX_FILE, options, 2);
	assert(handle);
	selinux_restorecon_set_sehandle(handle);
	errno = 0;
	rc = selinux_restorecon(root, FLAGS | extra);
	saved_errno = errno;
	/* closes the handle */
	selinux_restorecon_set_sehandle(NULL);
	errno = saved_errno;
	return rc;
}

static void check(bool ok, const char *what)
{
	checks++;
	if (!ok)
		failed++;
	printf("%s %u - %s\n", ok ? "ok" : "FAIL", checks, what);
}

static void write_specs(const char *fc, const char *type)
{
	FILE *fp = fopen(fc, "w");

	assert(fp);
	assert(fprintf(fp, "%s(/.*)? system_u:object_r:%s:s0\n", root, type) >
	       0);
	assert(fclose(fp) == 0);
}

int main(void)
{
	char file[128], fc_first[128], fc_second[128];
	unsigned char first[DIGEST_SIZE];
	unsigned int before;
	int fd, rc;

	alarm(15);
	assert(mkdtemp(root));
	assert(snprintf(file, sizeof(file), "%s/child", root) > 0);
	assert(snprintf(fc_first, sizeof(fc_first), "%s.first", root) > 0);
	assert(snprintf(fc_second, sizeof(fc_second), "%s.second", root) > 0);
	fd = open(file, O_CREAT | O_EXCL | O_WRONLY, 0600);
	assert(fd >= 0 && close(fd) == 0);
	write_specs(fc_first, "first_t");
	write_specs(fc_second, "second_t");

	/* a relabel that completes leaves its digest, and the next is skipped */
	rc = relabel(fc_first, 0);
	check(rc == 0 && stored && writes == 1 && strstr(label, "first_t"),
	      "a completed relabel stores a digest");
	memcpy(first, digest, sizeof(first));
	before = attempts;
	rc = relabel(fc_first, 0);
	check(rc == 0 && attempts == before && !removals,
	      "a matching digest skips the directory and is kept");

	/* nothing is removed where nothing is changed */
	rc = relabel(fc_second, SELINUX_RESTORECON_NOCHANGE);
	check(rc == 0 && stored && !removals &&
		      !memcmp(digest, first, sizeof(first)),
	      "a run that changes nothing keeps a digest that does not match");

	/* a relabel with other specifications fails part way */
	fail_relabel = true;
	rc = relabel(fc_second, 0);
	check(rc < 0 && errno == EACCES, "the relabel fails");
	check(removals == 1 && !stored,
	      "a failed relabel leaves no digest of the earlier specifications");
	fail_relabel = false;
	before = attempts;
	rc = relabel(fc_first, 0);
	check(rc == 0 && attempts == before + 1 && strstr(label, "first_t"),
	      "the earlier specifications are applied again, not skipped");
	check(stored && !memcmp(digest, first, sizeof(first)),
	      "and their digest is stored again");

	/* the same for a run that does not look at the digest (-I) */
	fail_relabel = true;
	rc = relabel(fc_second, SELINUX_RESTORECON_IGNORE_DIGEST);
	check(rc < 0 && !stored,
	      "a failed relabel that ignores digests leaves none either");
	fail_relabel = false;

	rc = relabel(fc_first, 0);
	assert(rc == 0 && stored);

	/* the digest cannot be removed: the files are relabeled all the same */
	before = attempts;
	fail_remove = EPERM;
	rc = relabel(fc_second, SELINUX_RESTORECON_COUNT_ERRORS);
	check(rc == 0 && attempts == before + 1 && strstr(label, "second_t"),
	      "the files are relabeled if the digest cannot be removed");
	check(selinux_restorecon_get_skipped_errors() == 0,
	      "and that is not counted as an error");
	check(stored && memcmp(digest, first, sizeof(first)),
	      "the completed relabel replaces the digest");

	/* it only stays if the relabel fails as well */
	rc = relabel(fc_first, 0);
	assert(rc == 0 && stored && !memcmp(digest, first, sizeof(first)));
	before = attempts;
	fail_relabel = true;
	rc = relabel(fc_second, 0);
	check(rc < 0 && errno == EACCES && attempts == before + 1,
	      "the relabel is tried and its failure is the one reported");
	check(stored && !memcmp(digest, first, sizeof(first)),
	      "the digest that could not be removed is still there");
	fail_relabel = false;
	fail_remove = 0;

	/* a relabel that does not process digests leaves one where it is */
	before = removals;
	reads = 0;
	rc = relabel(fc_second, SELINUX_RESTORECON_SKIP_DIGEST);
	check(rc == 0 && strstr(label, "second_t"),
	      "a relabel without digests changes the labels");
	check(!reads && removals == before && stored &&
		      !memcmp(digest, first, sizeof(first)),
	      "and neither reads nor removes the digest of an earlier run");

	/* a relabel that completes stores the digest of the new specifications */
	rc = relabel(fc_second, 0);
	check(rc == 0 && stored && memcmp(digest, first, sizeof(first)) &&
		      strstr(label, "second_t"),
	      "a completed relabel stores the digest of the new specifications");

	/* the digest cannot be read: the files are relabeled all the same */
	before = attempts;
	fail_get = EACCES;
	rc = relabel(fc_second, SELINUX_RESTORECON_COUNT_ERRORS);
	check(rc == 0 && attempts == before + 1,
	      "the directory is not skipped if its digest cannot be read");
	rc = relabel(fc_first, SELINUX_RESTORECON_COUNT_ERRORS);
	check(rc == 0 && attempts == before + 2 && strstr(label, "first_t"),
	      "the files are relabeled if the digest cannot be read");
	check(selinux_restorecon_get_skipped_errors() == 0,
	      "and that is not counted as an error");
	fail_get = 0;
	check(stored && !memcmp(digest, first, sizeof(first)),
	      "the completed relabel stores its digest");

	/* the digest cannot be written: the files are relabeled all the same */
	before = attempts;
	fail_set = ENOSPC;
	rc = relabel(fc_second, SELINUX_RESTORECON_COUNT_ERRORS);
	check(rc == 0 && attempts == before + 1 && strstr(label, "second_t"),
	      "the files are relabeled if the digest cannot be written");
	check(selinux_restorecon_get_skipped_errors() == 0,
	      "and that is not counted as an error");
	check(!stored, "no digest is left that does not match the labels");
	fail_set = 0;
	rc = relabel(fc_second, 0);
	check(rc == 0 && attempts == before + 2 && stored,
	      "the next relabel is not skipped, and stores the digest");

	assert(unlink(file) == 0);
	assert(rmdir(root) == 0);
	assert(unlink(fc_first) == 0);
	assert(unlink(fc_second) == 0);
	return failed ? 1 : 0;
}
