/*
 * Check that the instance of a user watches and relabels a home directory
 * that the account names through a symbolic link, as /home/alice where
 * /home is a link to /srv/home.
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

static char *name(const char *rest)
{
	char *path;

	if (asprintf(&path, "%s/%s", top, rest) < 0)
		exitApp("asprintf");
	return path;
}

static void make_dir(const char *rest)
{
	char *path = name(rest);

	if (mkdir(path, 0700) < 0)
		exitApp(path);
	free(path);
}

static void make_link(const char *target, const char *rest)
{
	char *path = name(rest);

	if (symlink(target, path) < 0)
		exitApp(path);
	free(path);
}

/*
 * Read a configuration with the one entry @entry for a user with the home
 * directory @home. Return whether a file is relabeled, and whether the
 * directory is watched in *watched.
 */
static int relabels(int fd, const char *home, const char *entry, int *watched)
{
	char *conf = name("etc/restorecond_user.conf");
	FILE *fp = fopen(conf, "w");

	if (!fp || fprintf(fp, "%s\n", entry) < 0 || fclose(fp) != 0)
		exitApp(conf);
	relabeled[0] = '\0';
	homedir = home;
	read_config(fd, conf);
	free(conf);
	*watched = !watch_list_isempty();
	watch_list_free(fd);
	return relabeled[0] != '\0';
}

int main(void)
{
	char expected[2 * PATH_MAX];
	const char *tmpdir = getenv("TMPDIR");
	char *account, *real, *home;
	int fd, watched;

	snprintf(top, sizeof(top), "%s/restorecond-test.XXXXXX",
		 tmpdir ? tmpdir : "/tmp");
	if (!mkdtemp(top) || !realpath(top, expected)) {
		perror(top);
		return 2;
	}
	strcpy(top, expected);
	make_dir("etc");
	make_dir("srv");
	make_dir("srv/home");
	make_dir("srv/home/alice");
	make_dir("srv/home/alice/notes");
	make_dir("srv/home/alice/secret");
	make_dir("srv/home/alice/secret/key");
	make_link("srv/home", "home");
	make_link("secret", "srv/home/alice/link");

	fd = inotify_init();
	if (fd < 0) {
		perror("inotify_init");
		return 2;
	}

	/* the home directory as the account has it, and where it is */
	account = name("home/alice");
	real = name("srv/home/alice");

	check("the name of the account is not watched as it is",
	      !relabels(fd, account, "~/*", &watched) && !watched);

	home = watch_homedir(account);
	check("the home directory is resolved", home && !strcmp(home, real));
	snprintf(expected, sizeof(expected), "%s/link\n%s/notes\n%s/secret\n",
		 real, real, real);
	check("its files are watched and relabeled by their real path",
	      home && relabels(fd, home, "~/*", &watched) && watched &&
		      !strcmp(relabeled, expected));
	check("a link below the home directory is still refused",
	      home && !relabels(fd, home, "~/link/*", &watched) && !watched);
	free(home);

	home = watch_homedir(real);
	check("a home directory without links stays as it is",
	      home && !strcmp(home, real));
	free(home);

	free(account);
	account = name("home/bob");
	home = watch_homedir(account);
	check("a home directory that is not there stays as it is",
	      home && !strcmp(home, account));
	free(home);
	free(account);
	free(real);

	close(fd);
	snprintf(expected, sizeof(expected), "rm -rf '%s'", top);
	if (system(expected) != 0)
		return 2;
	return failures ? 1 : 0;
}
