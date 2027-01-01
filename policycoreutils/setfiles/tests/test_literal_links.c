/* SPDX-License-Identifier: CC0-1.0 */
/*
 * Check which pathnames process_literal() hands on for the names of a list
 * that is read with -0: canonical ones, found by following only the
 * symbolic links that nobody but root and the caller can have made, and
 * without the flag by which selinux_restorecon(3) would follow every link
 * itself. A name that another link is in the way of is not handed on.
 * selinux_restorecon_parallel(3) is replaced by a stand-in that notes the
 * calls, so nothing is relabeled.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <selinux/restorecon.h>

#include "../restore.h"

int __wrap_selinux_restorecon_parallel(const char *pathname,
				       unsigned int restorecon_flags,
				       size_t nthreads);

/* the pathname and the flags of the last call, and the number of calls */
static char seen[PATH_MAX];
static unsigned int seen_flags;
static unsigned int calls;

int __wrap_selinux_restorecon_parallel(const char *pathname,
				       unsigned int restorecon_flags,
				       size_t nthreads)
{
	(void)nthreads;
	assert(strlen(pathname) < sizeof(seen));
	strcpy(seen, pathname);
	seen_flags = restorecon_flags;
	calls++;
	return 0;
}

/* the canonical name of the test directory */
static char top[PATH_MAX];

static int run(const char *name, unsigned int flags)
{
	static char progname[] = "test";
	struct restore_opts opts;
	long unsigned skipped = 0, relabeled = 0;

	memset(&opts, 0, sizeof(opts));
	opts.progname = progname;
	opts.restorecon_flags = flags;
	calls = 0;
	return process_literal(name, &opts, 1, &skipped, &relabeled);
}

/* name is relabeled as the file expected of the test directory */
static unsigned int relabels(const char *name, const char *expected)
{
	const unsigned int flags = SELINUX_RESTORECON_REALPATH |
				   SELINUX_RESTORECON_RECURSE;
	char path[PATH_MAX];

	assert(snprintf(path, sizeof(path), "%s%s", top, expected) <
	       (int)sizeof(path));
	assert(run(name, flags) == 0);
	if (calls != 1 || strcmp(seen, path) != 0) {
		fprintf(stderr, "%s: got \"%s\" in %u calls, expected \"%s\"\n",
			name, seen, calls, path);
		abort();
	}
	/* the links are followed here, and no others in the library */
	assert(seen_flags == SELINUX_RESTORECON_RECURSE);
	return 1;
}

/* name is not relabeled, and that is an error or not */
static unsigned int refuses(const char *name, unsigned int flags, int rc)
{
	flags |= SELINUX_RESTORECON_REALPATH;
	if (run(name, flags) != rc || calls != 0) {
		fprintf(stderr, "%s: relabeled as \"%s\" or not %d\n", name,
			seen, rc);
		abort();
	}
	return 1;
}

static void make_file(const char *path)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);

	assert(fd >= 0 && close(fd) == 0);
}

int main(void)
{
	char tmp[] = "/tmp/setfiles-literal-XXXXXX";
	char name[PATH_MAX];
	unsigned int cases = 0;

	/*
	 * home/alice/notes  home/alice/docs/plan
	 * srv/payroll/notes
	 * mine -> home/alice           a link of the caller, in a directory
	 *                              that nobody else can write to
	 * home/alice/out -> ../../srv/payroll
	 * home/alice/file -> notes
	 * shared/in -> ../srv/payroll  the same, in a directory that everybody
	 *                              can write to: anybody can replace it
	 * sticky/in -> ../srv/payroll  and in one with the sticky bit
	 */
	assert(mkdtemp(tmp));
	assert(realpath(tmp, top));
	assert(chdir(top) == 0);
	assert(mkdir("home", 0755) == 0 && mkdir("home/alice", 0755) == 0);
	assert(mkdir("home/alice/docs", 0755) == 0);
	assert(mkdir("srv", 0755) == 0 && mkdir("srv/payroll", 0700) == 0);
	assert(mkdir("shared", 0755) == 0 && chmod("shared", 0777) == 0);
	assert(mkdir("sticky", 0755) == 0 && chmod("sticky", 01777) == 0);
	make_file("home/alice/notes");
	make_file("home/alice/docs/plan");
	make_file("srv/payroll/notes");
	assert(symlink("home/alice", "mine") == 0);
	assert(symlink("../../srv/payroll", "home/alice/out") == 0);
	assert(symlink("notes", "home/alice/file") == 0);
	assert(symlink("../srv/payroll", "shared/in") == 0);
	assert(symlink("../srv/payroll", "sticky/in") == 0);

	/* A name without links is the one that is relabeled. */
	cases += relabels("home/alice/notes", "/home/alice/notes");
	assert(snprintf(name, sizeof(name), "%s/home/alice/docs", top) > 0);
	cases += relabels(name, "/home/alice/docs");
	cases += relabels("home/alice/docs/", "/home/alice/docs");
	cases += relabels("home//alice/./docs/../notes", "/home/alice/notes");
	cases += relabels("home/alice/docs/..", "/home/alice");
	cases += relabels(".", "");
	/* the file itself need not be there: the library says so */
	cases += relabels("home/alice/missing", "/home/alice/missing");

	/* The links that nobody else can have made are followed. */
	cases += relabels("mine/notes", "/home/alice/notes");
	cases += relabels("mine/out/notes", "/srv/payroll/notes");
	cases += relabels("sticky/in/notes", "/srv/payroll/notes");
	/* but not the file itself, which is relabeled if it is a link */
	cases += relabels("mine/file", "/home/alice/file");
	cases += relabels("mine", "/mine");
	cases += relabels("shared/in", "/shared/in");
	/* unless the name says so */
	cases += relabels("mine/.", "/home/alice");

	/*
	 * A link that somebody else can replace is not followed: the name
	 * is not relabeled, and nothing else is in its place.
	 */
	cases += refuses("shared/in/notes", 0, -1);
	cases += refuses("shared/in/.", 0, -1);
	cases += refuses("shared/in/notes", SELINUX_RESTORECON_IGNORE_NOENTRY,
			 -1);

	/* A directory that is not there is an error unless it is ignored. */
	cases += refuses("home/bob/notes", 0, -1);
	cases +=
		refuses("home/bob/notes", SELINUX_RESTORECON_IGNORE_NOENTRY, 0);

	/* Without the flag nothing is canonicalized, here or there. */
	assert(run("shared/in/notes", SELINUX_RESTORECON_RECURSE) == 0);
	assert(calls == 1 && strcmp(seen, "shared/in/notes") == 0);
	assert(seen_flags == SELINUX_RESTORECON_RECURSE);
	cases++;

	assert(chdir("/") == 0);
	assert(snprintf(name, sizeof(name), "rm -rf %s", top) > 0);
	assert(system(name) == 0);
	printf("Names read with -0: %u cases passed.\n", cases);
	return 0;
}
