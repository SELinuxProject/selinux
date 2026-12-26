/* SPDX-License-Identifier: CC0-1.0 */
/*
 * Check which pathnames process_glob() hands on for a name with wildcards:
 * "." and ".." only where they are written in the name, never as the match
 * of a wildcard, which would be the directory itself or its parent.
 * selinux_restorecon_parallel(3) is replaced by a stand-in that notes the
 * pathnames, so nothing is relabeled.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <fcntl.h>
#include <glob.h>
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

/* the pathnames of the calls, each followed by a space */
static char seen[512];

int __wrap_selinux_restorecon_parallel(const char *pathname,
				       unsigned int restorecon_flags,
				       size_t nthreads)
{
	size_t len = strlen(seen);

	(void)restorecon_flags;
	(void)nthreads;
	assert(len + strlen(pathname) + 2 <= sizeof(seen));
	sprintf(seen + len, "%s ", pathname);
	return 0;
}

static unsigned int check(const char *name, const char *expected)
{
	struct restore_opts opts;
	long unsigned skipped = 0, relabeled = 0;
	char *operand = strdup(name);

	assert(operand);
	memset(&opts, 0, sizeof(opts));
	seen[0] = '\0';
	assert(process_glob(operand, &opts, 1, &skipped, &relabeled) == 0);
	if (strcmp(seen, expected) != 0) {
		fprintf(stderr, "%s: got \"%s\", expected \"%s\"\n", name, seen,
			expected);
		abort();
	}
	free(operand);
	return 1;
}

static void make_file(const char *path)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);

	assert(fd >= 0 && close(fd) == 0);
}

int main(void)
{
	char tmp[] = "/tmp/setfiles-glob-XXXXXX";
	unsigned int cases = 0;

	/*
	 * alice/.bashrc  alice/docs/.draft  alice/docs/plan  alice/notes
	 * bob/ledger  dots/.hidden  empty/
	 */
	assert(mkdtemp(tmp));
	assert(chdir(tmp) == 0);
	assert(mkdir("alice", 0700) == 0 && mkdir("alice/docs", 0700) == 0);
	assert(mkdir("bob", 0700) == 0 && mkdir("dots", 0700) == 0);
	assert(mkdir("empty", 0700) == 0);
	make_file("alice/.bashrc");
	make_file("alice/docs/.draft");
	make_file("alice/docs/plan");
	make_file("alice/notes");
	make_file("bob/ledger");
	make_file("dots/.hidden");

	/* A wildcard matches the hidden files, but not "." and "..". */
	assert(chdir("alice") == 0);
	cases += check("*", ".bashrc docs notes ");
	cases += check(".*", ".bashrc ");
	cases += check("./*", "./.bashrc ./docs ./notes ");
	cases += check("../*", "../alice ../bob ../dots ../empty ");
	/* nothing has a name of two characters: the name is taken as it is */
	cases += check("??", "?? ");

	assert(chdir("../dots") == 0);
	cases += check("*", ".hidden ");
	assert(chdir("../empty") == 0);
	cases += check("*", "* ");
	cases += check(".*", ".* ");

	/* What is written in the name is kept. */
	assert(chdir("../alice") == 0);
	cases += check(".", ". ");
	cases += check("..", ".. ");
	cases += check("./.", "./. ");
	cases += check("docs/..", "docs/.. ");
	cases += check("../bob/.", "../bob/. ");
	cases += check("../..", "../.. ");
	cases += check("notes", "notes ");
	cases += check("missing", "missing ");
#ifdef GLOB_BRACE
	cases += check("{../bob,../dots}", "../bob ../dots ");
#endif

#ifdef GLOB_ALTDIRFUNC
	/*
	 * These need glob(3) to read the directories through the functions
	 * of setfiles. Where it cannot, a "." or ".." at the end of what a
	 * name expands to is taken for the match of a wildcard.
	 */
#ifdef GLOB_BRACE
	cases += check("{..,notes}", ".. notes ");
#endif
	cases += check("*/*", "docs/.draft docs/plan ");
	cases += check("../*/*",
		       "../alice/.bashrc ../alice/docs ../alice/notes "
		       "../bob/ledger ../dots/.hidden ");
	cases += check("*/.", "docs/. ");
	cases += check("*/..", "docs/.. ");
#endif

	assert(chdir(tmp) == 0);
	assert(unlink("alice/.bashrc") == 0);
	assert(unlink("alice/docs/.draft") == 0);
	assert(unlink("alice/docs/plan") == 0);
	assert(unlink("alice/notes") == 0);
	assert(unlink("bob/ledger") == 0);
	assert(unlink("dots/.hidden") == 0);
	assert(rmdir("alice/docs") == 0 && rmdir("alice") == 0);
	assert(rmdir("bob") == 0 && rmdir("dots") == 0 && rmdir("empty") == 0);
	assert(chdir("/") == 0 && rmdir(tmp) == 0);

	printf("setfiles glob: %u names passed\n", cases);
	return 0;
}
