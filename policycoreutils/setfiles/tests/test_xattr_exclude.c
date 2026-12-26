/* SPDX-License-Identifier: CC0-1.0 */
/*
 * Run restorecon_xattr's main() against stand-ins for the libselinux calls
 * and check which directories it excludes for -e.  The walk is over the
 * canonical name of the pathname, so a directory that is named through a
 * symbolic link has to be excluded by its canonical name as well.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/selinux.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>

int __real_main(int argc, char **argv);
int __wrap_main(void);
int __wrap_is_selinux_enabled(void);
struct selabel_handle *__wrap_selabel_open(unsigned int backend,
					   const struct selinux_opt *opts,
					   unsigned nopts);
void __wrap_selabel_close(struct selabel_handle *handle);
void __wrap_selinux_restorecon_set_sehandle(struct selabel_handle *handle);
void __wrap_selinux_restorecon_set_exclude_list(const char **exclude_list);
int __wrap_selinux_restorecon_xattr(const char *pathname,
				    unsigned int xattr_flags,
				    struct dir_xattr ***xattr_list);

/* The directories that the walk has to skip, and those it was told to. */
static const char *expected[4];
static const char **excluded;
static bool walked;

int __wrap_is_selinux_enabled(void)
{
	return 1;
}

struct selabel_handle *__wrap_selabel_open(unsigned int backend,
					   const struct selinux_opt *opts,
					   unsigned nopts)
{
	static long handle;

	(void)backend;
	(void)opts;
	(void)nopts;
	return (void *)&handle;
}

void __wrap_selabel_close(struct selabel_handle *handle)
{
	(void)handle;
}

void __wrap_selinux_restorecon_set_sehandle(struct selabel_handle *handle)
{
	(void)handle;
}

void __wrap_selinux_restorecon_set_exclude_list(const char **exclude_list)
{
	excluded = exclude_list;
}

static bool is_excluded(const char *directory)
{
	size_t i;

	for (i = 0; excluded && excluded[i]; i++) {
		if (strcmp(excluded[i], directory) == 0)
			return true;
	}
	return false;
}

int __wrap_selinux_restorecon_xattr(const char *pathname,
				    unsigned int xattr_flags,
				    struct dir_xattr ***xattr_list)
{
	size_t i, n = 0;

	(void)pathname;
	(void)xattr_flags;
	(void)xattr_list;

	for (i = 0; expected[i]; i++)
		assert(is_excluded(expected[i]));
	while (excluded && excluded[n])
		n++;
	assert(n == i);
	walked = true;
	return 0;
}

static void run_case(const char *exclude, const char *pathname,
		     const char *want1, const char *want2)
{
	char *argv[] = { strdup("restorecon_xattr"),
			 strdup("-r"),
			 strdup("-e"),
			 strdup(exclude),
			 strdup(pathname),
			 NULL };
	int status;
	pid_t pid;

	expected[0] = want1;
	expected[1] = want2;
	expected[2] = NULL;

	pid = fork();
	assert(pid >= 0);
	if (!pid) {
		alarm(15);
		/* tell the parent that the walk was reached */
		exit(__real_main(5, argv) == 0 && walked ? 42 : 1);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 42);
	free(argv[0]);
	free(argv[1]);
	free(argv[2]);
	free(argv[3]);
	free(argv[4]);
}

static char *path(const char *base, const char *name)
{
	char *p;

	assert(asprintf(&p, "%s/%s", base, name) > 0);
	return p;
}

int __wrap_main(void)
{
	char template[] = "/tmp/test-xattr-exclude-XXXXXX";
	char *base, *real, *dir, *link, *linked, *dotted, *missing;

	assert(mkdtemp(template));
	base = realpath(template, NULL);
	assert(base);

	real = path(base, "real");
	dir = path(base, "real/dir");
	link = path(base, "link");
	linked = path(base, "link/dir");
	dotted = path(base, "real/../real/./dir");
	missing = path(base, "link/missing");
	assert(mkdir(real, 0700) == 0 && mkdir(dir, 0700) == 0);
	assert(symlink("real", link) == 0);

	/* a canonical name is excluded once, as given */
	run_case(dir, base, dir, NULL);
	/* a name through a link: as given and by its canonical name */
	run_case(linked, base, linked, dir);
	run_case(dotted, link, dotted, dir);
	/* the link itself: also what it leads to */
	run_case(link, base, link, real);
	/* a name that is not there is ignored, and nothing is excluded */
	run_case(missing, base, NULL, NULL);

	assert(unlink(link) == 0 && rmdir(dir) == 0 && rmdir(real) == 0);
	assert(rmdir(base) == 0);
	free(base);
	free(real);
	free(dir);
	free(link);
	free(linked);
	free(dotted);
	free(missing);

	printf("restorecon_xattr -e: 5 cases passed\n");
	return 0;
}
