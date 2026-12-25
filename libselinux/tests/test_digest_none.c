/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>
#include <selinux/selinux.h>

#define BASE "/srv(/.*)? system_u:object_r:srv_t:s0\n"
#define NONE "<<none>>"
#define TMP "system_u:object_r:tmp_t:s0"

static struct entry {
	ino_t ino;
	int present;
	unsigned char hash[20];
} entries[16];
static unsigned nentries, attempts;
static ino_t target;
static char last_context[128];

int __wrap_fstatfs(int fd, struct statfs *buf);
int __wrap_fstatfs64(int fd, struct statfs64 *buf);
int __wrap_getfilecon_raw(const char *path, char **context);
int __wrap_setfilecon_raw(const char *path, const char *context);
ssize_t __wrap_getxattr(const char *path, const char *name, void *value,
			size_t size);
int __wrap_fsetxattr(int fd, const char *name, const void *value, size_t size,
		     int flags);
int __wrap_fremovexattr(int fd, const char *name);

/* Directory digests are not used on tmpfs, where the test tree may live. */
int __real_fstatfs(int fd, struct statfs *buf);
int __wrap_fstatfs(int fd, struct statfs *buf)
{
	int rc = __real_fstatfs(fd, buf);
	if (!rc)
		buf->f_type = 0xef53;
	return rc;
}
int __real_fstatfs64(int fd, struct statfs64 *buf);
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
	struct stat sb;
	assert(stat(path, &sb) == 0);
	if (sb.st_ino == target) {
		attempts++;
		assert(strlen(context) < sizeof(last_context));
		strcpy(last_context, context);
	}
	return 0;
}
ssize_t __wrap_getxattr(const char *path, const char *name, void *value,
			size_t size)
{
	struct stat sb;
	assert(!strcmp(name, "security.sehash") && size >= 20);
	assert(stat(path, &sb) == 0);
	for (unsigned i = 0; i < nentries; i++) {
		if (entries[i].ino == sb.st_ino && entries[i].present) {
			memcpy(value, entries[i].hash, 20);
			return 20;
		}
	}
	errno = ENODATA;
	return -1;
}
int __wrap_fremovexattr(int fd, const char *name)
{
	struct stat sb;
	assert(!strcmp(name, "security.sehash"));
	assert(fstat(fd, &sb) == 0);
	for (unsigned i = 0; i < nentries; i++) {
		if (entries[i].ino == sb.st_ino && entries[i].present) {
			entries[i].present = 0;
			return 0;
		}
	}
	errno = ENODATA;
	return -1;
}
int __wrap_fsetxattr(int fd, const char *name, const void *value, size_t size,
		     int flags)
{
	struct stat sb;
	unsigned i;
	(void)flags;
	assert(!strcmp(name, "security.sehash") && size == 20);
	assert(fstat(fd, &sb) == 0);
	for (i = 0; i < nentries && entries[i].ino != sb.st_ino; i++) {
	}
	if (i == nentries) {
		assert(nentries < 16);
		entries[nentries++].ino = sb.st_ino;
	}
	memcpy(entries[i].hash, value, 20);
	entries[i].present = 1;
	return 0;
}

static struct selabel_handle *open_rules(const char *fc, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

static struct selabel_handle *open_rules(const char *fc, const char *fmt, ...)
{
	struct selinux_opt opts[] = { { SELABEL_OPT_PATH, fc },
				      { SELABEL_OPT_BASEONLY, "1" },
				      { SELABEL_OPT_DIGEST, "1" } };
	va_list ap;
	FILE *fp = fopen(fc, "we");
	assert(fp);
	va_start(ap, fmt);
	assert(vfprintf(fp, fmt, ap) >= 0);
	va_end(ap);
	assert(fclose(fp) == 0);
	struct selabel_handle *h = selabel_open(SELABEL_CTX_FILE, opts, 3);
	assert(h);
	return h;
}

/*
 * Checks the lookup of the regular file @file, which must give a context with
 * @type or fail with ENOENT if @type is NULL, and returns in @digest the one
 * of @dir.
 */
static void probe(struct selabel_handle *h, const char *dir, const char *file,
		  const char *type, uint8_t digest[20])
{
	char *context = NULL;

	errno = 0;
	if (type) {
		assert(selabel_lookup_raw(h, &context, file, S_IFREG) == 0);
		assert(strstr(context, type));
		freecon(context);
	} else {
		assert(selabel_lookup_raw(h, &context, file, S_IFREG) < 0);
		assert(errno == ENOENT && !context);
	}
	assert(selabel_partial_match(h, dir));
	assert(selabel_hash_all_partial_matches(h, dir, digest));
	selabel_close(h);
}

/*
 * A <<none>> entry changes what lookups at and below a directory return, and
 * so has to change the digest of that directory like any other entry.
 */
static unsigned check_hashes(const char *fc)
{
	static const struct {
		const char *none; /* what the <<none>> entry is for */
		const char *file; /* a file it applies to */
		const char *dir; /* the directory to get the digest of */
	} tests[] = {
		/* literal and regex entries in nodes below the directory's */
		{ "/srv/tmp/f", "/srv/tmp/f", "/srv" },
		{ "/srv/tmp/f", "/srv/tmp/f", "/srv/tmp" },
		{ "/srv/tmp/.*", "/srv/tmp/f", "/srv" },
		{ "/srv/tmp/.*", "/srv/tmp/f", "/srv/t" },
		/* the same in the directory's own node and in a parent node */
		{ "/srv/tmp/a", "/srv/tmp/a", "/srv/tmp/a" },
		{ "/srv/tmp/.*", "/srv/tmp/a/f", "/srv/tmp/a" },
		{ "/srv/t[a-z]+/.*", "/srv/tmp/a/f", "/srv/tmp" },
		{ "/srv/t[a-z]+/.*", "/srv/tmp/a/f", "/srv/tmp/a" },
	};
	unsigned cases = 0;

	for (unsigned t = 0; t < sizeof(tests) / sizeof(tests[0]); t++) {
		const char *none = tests[t].none, *file = tests[t].file;
		const char *dir = tests[t].dir;
		uint8_t plain[20], excluded[20], other[20], labeled[20],
			typed[20], sentinel[20];
		struct selabel_handle *h;

		probe(open_rules(fc, BASE), dir, file, ":srv_t:", plain);
		probe(open_rules(fc, BASE "%s " NONE "\n", none), dir, file,
		      NULL, excluded);
		probe(open_rules(fc, BASE "%s " NONE "\n/opt/.* " NONE "\n",
				 none),
		      dir, file, NULL, other);
		probe(open_rules(fc, BASE "%s " TMP "\n", none), dir, file,
		      ":tmp_t:", labeled);
		probe(open_rules(fc, BASE "%s -b " NONE "\n", none), dir, file,
		      ":srv_t:", typed);

		/* adding, removing, replacing or narrowing the entry shows */
		assert(memcmp(excluded, plain, 20) != 0);
		assert(memcmp(excluded, labeled, 20) != 0);
		assert(memcmp(excluded, typed, 20) != 0);
		assert(memcmp(typed, plain, 20) != 0);
		/* a <<none>> entry for another directory does not */
		assert(memcmp(excluded, other, 20) == 0);

		/* <<none>> entries alone label nothing: there is no digest */
		h = open_rules(fc, "%s " NONE "\n/srv/t.* -b " NONE "\n", none);
		memset(sentinel, 0xa5, 20);
		memcpy(other, sentinel, 20);
		errno = 0;
		assert(!selabel_hash_all_partial_matches(h, dir, other));
		assert(errno == ENOENT && !memcmp(other, sentinel, 20));
		assert(!selabel_partial_match(h, dir));
		selabel_close(h);
		cases++;
	}

	return cases;
}

/*
 * A directory that was relabeled while an entry below it was <<none>> must
 * not be skipped because of its digest once that entry is gone.
 */
static void check_restorecon(const char *tmp, const char *fc)
{
	char root[128], cache[128], report[128];
	unsigned flags = SELINUX_RESTORECON_RECURSE |
			 SELINUX_RESTORECON_IGNORE_MOUNTS |
			 SELINUX_RESTORECON_SET_SPECFILE_CTX;
	struct selabel_handle *h;
	struct stat sb;

	snprintf(root, sizeof(root), "%s/data", tmp);
	snprintf(cache, sizeof(cache), "%s/data/cache", tmp);
	snprintf(report, sizeof(report), "%s/data/cache/report", tmp);
	assert(mkdir(root, 0700) == 0 && mkdir(cache, 0700) == 0);
	int fd = open(report, O_CREAT | O_EXCL | O_WRONLY, 0600);
	assert(fd >= 0 && close(fd) == 0);
	assert(stat(report, &sb) == 0);
	target = sb.st_ino;

	h = open_rules(fc,
		       "%s/data(/.*)? system_u:object_r:data_t:s0\n"
		       "%s/data/cache/.* " NONE "\n",
		       tmp, tmp);
	selinux_restorecon_set_sehandle(h);
	assert(selinux_restorecon(root, flags) == 0);
	assert(attempts == 0 && nentries == 2);
	selinux_restorecon_set_sehandle(NULL);

	h = open_rules(fc, "%s/data(/.*)? system_u:object_r:data_t:s0\n", tmp);
	selinux_restorecon_set_sehandle(h);
	assert(selinux_restorecon(root, flags) == 0);
	assert(attempts == 1 && strstr(last_context, ":data_t:"));
	/* unchanged entries still let the next run skip the tree */
	assert(selinux_restorecon(root, flags) == 0);
	assert(attempts == 1 && nentries == 2);
	selinux_restorecon_set_sehandle(NULL);

	assert(unlink(report) == 0 && rmdir(cache) == 0 && rmdir(root) == 0);
}

int main(void)
{
	char tmp[] = "/tmp/selinux-digest-none-XXXXXX", fc[64];
	unsigned cases;

	assert(mkdtemp(tmp));
	snprintf(fc, sizeof(fc), "%s/file_contexts", tmp);
	cases = check_hashes(fc);
	check_restorecon(tmp, fc);
	assert(unlink(fc) == 0 && rmdir(tmp) == 0);
	printf("digest-none: %u scenarios passed\n", cases + 1);
	return 0;
}
