/*
 * Check that restorecond does not relabel files through a path with a "."
 * or ".." component.
 *
 * The home directory of a user is put in front of the "~" entries of the
 * configuration, as the account has it. selinux_restorecon() looks the
 * label up by the path it is given, so for a home of /etc/../home/user the
 * files of /home/user got the labels of files in /etc.
 *
 * watch.c is compiled into the test, with selinux_restorecon() replaced by
 * a function that records its path, so that neither SELinux nor root is
 * needed.
 */
#define _GNU_SOURCE
#include <sys/inotify.h>
#include <sys/stat.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define selinux_restorecon test_selinux_restorecon
#include "../watch.c"

int debug_mode = 0;
int run_as_user = 1;
int master_wd = -1;
const char *homedir = "/";
volatile sig_atomic_t terminate = 0;
struct restore_opts r_opts;

/* The file contexts are not reloaded here. */
void restore_refresh(struct restore_opts *opts __attribute__((unused)))
{
}

void exitApp(const char *msg)
{
	perror(msg);
	exit(2);
}

int utmpwatcher_handle(int inotify_fd __attribute__((unused)),
		       int wd __attribute__((unused)))
{
	return 0;
}

void utmpwatcher_add(int inotify_fd __attribute__((unused)),
		     const char *path __attribute__((unused)))
{
}

void utmpwatcher_free(void)
{
}

/* The paths that restorecond asked to have relabeled, one per line. */
static char relabeled[8 * PATH_MAX];

int test_selinux_restorecon(const char *pathname,
			    unsigned int flags __attribute__((unused)))
{
	strcat(relabeled, pathname);
	strcat(relabeled, "\n");
	return 0;
}

static char top[PATH_MAX];
static int failures;

static void check(const char *what, int ok)
{
	printf("%s: %s\n", ok ? "ok" : "FAIL", what);
	if (!ok)
		failures++;
}

static void make_dir(const char *name)
{
	char *path;

	if (asprintf(&path, "%s/%s", top, name) < 0)
		exitApp("asprintf");
	if (mkdir(path, 0700) < 0)
		exitApp(path);
	free(path);
}

/*
 * Give restorecond the entry "/ *" for a user with the given home directory
 * below the test directory. Return whether it has a file relabeled, and
 * whether it watches the directory in *watched.
 */
static int relabels(int fd, const char *home, int *watched)
{
	char *path;

	relabeled[0] = '\0';
	if (asprintf(&path, "%s/%s/*", top, home) < 0)
		exitApp("asprintf");
	watch_list_add(fd, path);
	free(path);
	*watched = !watch_list_isempty();
	watch_list_free(fd);
	return relabeled[0] != '\0';
}

int main(void)
{
	char expected[2 * PATH_MAX];
	const char *tmpdir = getenv("TMPDIR");
	int fd, watched;

	snprintf(top, sizeof(top), "%s/restorecond-test.XXXXXX",
		 tmpdir ? tmpdir : "/tmp");
	if (!mkdtemp(top) || !realpath(top, expected)) {
		perror(top);
		return 2;
	}
	strcpy(top, expected);
	make_dir("etc");
	make_dir("home");
	make_dir("home/alice");
	make_dir("home/alice/notes");

	fd = inotify_init();
	if (fd < 0) {
		perror("inotify_init");
		return 2;
	}

	snprintf(expected, sizeof(expected), "%s/home/alice/notes\n", top);
	check("a home directory is watched and its files are relabeled",
	      relabels(fd, "home/alice", &watched) && watched &&
		      !strcmp(relabeled, expected));
	check("a home directory with .. is refused",
	      !relabels(fd, "etc/../home/alice", &watched) && !watched);
	check("a home directory with . is refused",
	      !relabels(fd, "home/./alice", &watched) && !watched);
	check("a home directory that ends in .. is refused",
	      !relabels(fd, "home/alice/notes/..", &watched) && !watched);
	check("a pattern that matches .. relabels nothing",
	      !relabels(fd, "etc/.?/home/alice", &watched) && !watched);

	close(fd);
	snprintf(expected, sizeof(expected), "rm -rf '%s'", top);
	if (system(expected) != 0)
		return 2;
	return failures ? 1 : 0;
}
