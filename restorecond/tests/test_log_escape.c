/*
 * Check that restorecond writes the control characters of a file name as
 * \ooo in its own messages.
 *
 * When a file cannot be relabeled, restorecond says so with its name, and
 * the name is the choice of whoever put the file into a watched directory:
 * with a newline in it, the rest of the name was a line of its own.
 *
 * watch.c is compiled into the test, with selinux_restorecon() replaced by
 * a function that fails, so that neither SELinux nor root is needed.
 */
#define _GNU_SOURCE
#include <sys/inotify.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <limits.h>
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

int test_selinux_restorecon(const char *pathname __attribute__((unused)),
			    unsigned int flags __attribute__((unused)))
{
	errno = EPERM;
	return -1;
}

#define NAME "page\nUnable to relabel (forged) \033[31mline"
#define ESCAPED "page\\012Unable to relabel (forged) \\033[31mline"

static char top[PATH_MAX];
static char messages[PATH_MAX];
static int failures;

static int saved = -1;

/* Have what follows written to a file in place of stderr or stdout. */
static void capture(FILE *stream)
{
	int fd;

	fflush(stream);
	saved = dup(fileno(stream));
	fd = open(messages, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (saved < 0 || fd < 0 || dup2(fd, fileno(stream)) < 0)
		exitApp(messages);
	close(fd);
}

/* Check that this one line was written to the file, and nothing else. */
static void check(const char *what, FILE *stream, const char *line)
{
	char buf[2 * PATH_MAX];
	ssize_t len;
	int fd, ok;

	fflush(stream);
	if (dup2(saved, fileno(stream)) < 0)
		exitApp("dup2");
	close(saved);

	fd = open(messages, O_RDONLY);
	len = fd < 0 ? -1 : read(fd, buf, sizeof(buf) - 1);
	if (len < 0)
		exitApp(messages);
	close(fd);
	buf[len] = '\0';

	ok = !strcmp(buf, line);
	printf("%s: %s\n", ok ? "ok" : "FAIL", what);
	if (!ok)
		failures++;
}

int main(void)
{
	char *path, *line;
	const char *tmpdir = getenv("TMPDIR");
	int fd;

	snprintf(top, sizeof(top), "%s/restorecond-test.XXXXXX",
		 tmpdir ? tmpdir : "/tmp");
	if (!mkdtemp(top) || !realpath(top, messages))
		exitApp(top);
	strcpy(top, messages);
	strcat(messages, "/messages");

	if (asprintf(&path, "%s/dir/%s", top, NAME) < 0 ||
	    asprintf(&line, "Unable to relabel (%s/dir/%s) %s\n", top, ESCAPED,
		     strerror(EPERM)) < 0)
		exitApp("asprintf");
	*strrchr(path, '/') = '\0';
	if (mkdir(path, 0700) < 0)
		exitApp(path);
	*strchr(path, '\0') = '/';
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (fd < 0)
		exitApp(path);
	close(fd);
	strcpy(strrchr(path, '/'), "/*");

	fd = inotify_init();
	if (fd < 0)
		exitApp("inotify_init");

	/* the scan of the directory when it is added to the watch list */
	capture(stderr);
	watch_list_add(fd, path);
	check("the name of a file found in a directory is escaped", stderr,
	      line);

	/* the event for a file that was created or moved there later */
	capture(stderr);
	watch_list_find(firstDir->wd, NAME);
	check("the name of a file of an event is escaped", stderr, line);

	free(line);
	if (asprintf(&line, "%d: File=%s\n", firstDir->wd + 1, ESCAPED) < 0)
		exitApp("asprintf");
	/* an event of a directory that is not watched: only the event is shown */
	debug_mode = 1;
	capture(stdout);
	watch_list_find(firstDir->wd + 1, NAME);
	debug_mode = 0;
	check("the name of a file is escaped in the debug output", stdout,
	      line);

	watch_list_free(fd);
	close(fd);
	free(line);
	free(path);
	if (asprintf(&line, "rm -rf '%s'", top) < 0)
		return 2;
	fd = system(line);
	free(line);
	if (fd != 0)
		return 2;
	return failures ? 1 : 0;
}
