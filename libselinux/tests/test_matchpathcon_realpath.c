/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <selinux/selinux.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define REAL_CONTEXT "system_u:object_r:real_t:s0"
#define USER_CONTEXT "system_u:object_r:user_t:s0"

/* Each stretch is a valid symlink target, two in a row exceed PATH_MAX. */
#define DEEP_NAME 250
#define DEEP_LEVELS 10

static char root[PATH_MAX];
static unsigned int cases;

/* A message callback is free to change errno, as stdio may. */
static void quiet_printf(const char *fmt, ...)
{
	(void)fmt;
	errno = EBADF;
}

/* No policy knows these contexts, so do not ask the kernel about them. */
static int keep_context(const char *path, unsigned lineno, char **context)
{
	(void)path;
	(void)lineno;
	(void)context;
	return 0;
}

/* The name below the test directory; valid until the next call. */
static char *name(const char *suffix)
{
	static char buf[PATH_MAX];
	int rc = snprintf(buf, sizeof(buf), "%s%s", root, suffix);

	assert(rc > 0 && (size_t)rc < sizeof(buf));
	return buf;
}

static void remove_tree(int parent, const char *entry)
{
	int fd = openat(parent, entry, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
	struct dirent *de;
	DIR *dir;

	if (fd < 0) {
		assert(unlinkat(parent, entry, 0) == 0);
		return;
	}
	dir = fdopendir(fd);
	assert(dir);
	while ((de = readdir(dir))) {
		if (strcmp(de->d_name, ".") && strcmp(de->d_name, ".."))
			remove_tree(fd, de->d_name);
	}
	assert(closedir(dir) == 0);
	assert(unlinkat(parent, entry, AT_REMOVEDIR) == 0);
}

/* Descend through DEEP_LEVELS new directories and return their joint name. */
static const char *descend(void)
{
	static char deep[DEEP_LEVELS * (DEEP_NAME + 1) + sizeof("hop")];
	char component[DEEP_NAME + 1];
	char *p = deep;

	memset(component, 'd', DEEP_NAME);
	component[DEEP_NAME] = '\0';
	for (int i = 0; i < DEEP_LEVELS; i++) {
		assert(mkdir(component, 0700) == 0 && chdir(component) == 0);
		p = stpcpy(stpcpy(p, component), "/");
	}
	strcpy(p, "hop");
	return deep;
}

/*
 * user/plain is an ordinary symlink to real.  user/project reaches real as
 * well, but through two symlinks that each pass a stretch of directories:
 * the kernel follows them one at a time, while the name of the second one
 * is longer than PATH_MAX and thus more than realpath(3) can resolve.
 */
static void build_tree(void)
{
	const char *deep;
	FILE *fp;
	int fd;

	assert(mkdir(name("/real"), 0700) == 0);
	assert(mkdir(name("/user"), 0700) == 0);
	fd = open(name("/real/file"), O_CREAT | O_EXCL | O_WRONLY, 0600);
	assert(fd >= 0 && close(fd) == 0);
	assert(symlink("file", name("/real/link")) == 0);
	assert(symlink("../real", name("/user/plain")) == 0);
	assert(symlink("loop", name("/user/loop")) == 0);
	assert(mkdir(name("/user/closed"), 0) == 0);

	assert(chdir(name("/user")) == 0);
	deep = descend();
	assert(symlink(deep, name("/user/project")) == 0);
	assert(symlink(deep, "hop") == 0);
	descend();
	assert(symlink(name("/real"), "hop") == 0);
	assert(chdir("/") == 0);

	fp = fopen(name("/file_contexts"), "w");
	assert(fp);
	assert(fprintf(fp, "%s/real(/.*)?\t" REAL_CONTEXT "\n", root) > 0);
	assert(fprintf(fp, "%s/user(/.*)?\t" USER_CONTEXT "\n", root) > 0);
	assert(fclose(fp) == 0);
}

static void expect_context(const char *path, mode_t mode, const char *expected)
{
	char *con = NULL;

	assert(matchpathcon(path, mode, &con) == 0);
	assert(con && strcmp(con, expected) == 0);
	freecon(con);
	cases++;
}

static void expect_failure(const char *path, mode_t mode, int error)
{
	char *con = NULL;

	errno = 0;
	assert(matchpathcon(path, mode, &con) == -1);
	assert(errno == error && !con);
	errno = 0;
	assert(matchpathcon_index(path, mode, &con) == -1);
	assert(errno == error && !con);
	errno = 0;
	assert(selinux_file_context_verify(path, mode) == -1);
	assert(errno == error);
	cases++;
}

int main(void)
{
	char template[] = "/tmp/matchpathcon-realpath-XXXXXX";
	char resolved[PATH_MAX + 1];
	struct stat sb;

	alarm(15);
	assert(mkdtemp(template));
	assert(realpath(template, root));
	build_tree();

	set_matchpathcon_printf(quiet_printf);
	set_matchpathcon_canoncon(keep_context);
	set_matchpathcon_flags(MATCHPATHCON_NOTRANS);
	assert(matchpathcon_init(name("/file_contexts")) == 0);

	/* Both names reach the file, only one of them can be resolved. */
	assert(stat(name("/user/plain/file"), &sb) == 0 && S_ISREG(sb.st_mode));
	assert(stat(name("/user/project/file"), &sb) == 0 &&
	       S_ISREG(sb.st_mode));
	assert(realpath(name("/user/plain/file"), resolved));
	assert(!realpath(name("/user/project/file"), resolved) &&
	       errno == ENAMETOOLONG);

	/* Resolved names are matched after resolution. */
	expect_context(name("/user/plain/file"), S_IFREG, REAL_CONTEXT);
	expect_context(name("/user/plain/file"), 0, REAL_CONTEXT);
	expect_context(name("/user/plain/link"), S_IFLNK, REAL_CONTEXT);
	expect_context(name("/user/plain"), S_IFLNK, USER_CONTEXT);

	/* Names of nothing are still matched as given. */
	expect_context(name("/user/missing"), S_IFREG, USER_CONTEXT);
	expect_context(name("/user/missing"), 0, USER_CONTEXT);
	expect_context(name("/user/missing/link"), S_IFLNK, USER_CONTEXT);

	/* So are names that no file can be reached through. */
	expect_context(name("/real/file/below"), S_IFREG, REAL_CONTEXT);
	expect_context(name("/real/file/below"), S_IFLNK, REAL_CONTEXT);
	expect_context(name("/user/closed/file"), S_IFREG, USER_CONTEXT);
	expect_context(name("/user/closed/dir/link"), S_IFLNK, USER_CONTEXT);
	expect_context(name("/user/loop/file"), S_IFREG, USER_CONTEXT);
	expect_context(name("/user/loop/link"), S_IFLNK, USER_CONTEXT);

	/* Names that cannot be resolved must not be matched as given. */
	expect_failure(name("/user/project/file"), S_IFREG, ENAMETOOLONG);
	expect_failure(name("/user/project/file"), 0, ENAMETOOLONG);
	expect_failure(name("/user/project/link"), S_IFLNK, ENAMETOOLONG);

	matchpathcon_fini();
	assert(chmod(name("/user/closed"), 0700) == 0);
	remove_tree(AT_FDCWD, root);
	printf("Matchpathcon realpath: %u cases passed.\n", cases);
	return 0;
}
