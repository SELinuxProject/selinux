/*
 * The watch list has to be read again when the file is replaced by rename(2),
 * which is what "sed -i" and most configuration management tools do, and
 * not only when it is modified in place.
 *
 * The listed file never exists, so nothing is relabeled and the test runs
 * without SELinux: it only checks whether the list is empty.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include "../restore.h"
#include "../restorecond.h"
#include "../utmpwatcher.h"

int debug_mode = 0;
const char *homedir = "/";
volatile sig_atomic_t terminate = 0;
int master_wd = -1;
int run_as_user = 0;
struct restore_opts r_opts;

/* Relative to the temporary directory the test runs in. */
static const char list[] = "restorecond.conf";
static const char backup[] = "restorecond.conf~";
static const char entry[] = "watched/file\n";

void exitApp(const char *msg)
{
	perror(msg);
	abort();
}

void restore_refresh(struct restore_opts *opts __attribute__((unused)))
{
}

void utmpwatcher_free(void)
{
}

static void replace(const char *line);

/* Set to replace the list once more while it is being read. */
static const char *replace_while_reading;

int utmpwatcher_handle(int inotify_fd __attribute__((unused)),
		       int wd __attribute__((unused)))
{
	return -1;
}

/* Called for a line of the list that starts with "~". */
void utmpwatcher_add(int inotify_fd __attribute__((unused)),
		     const char *path __attribute__((unused)))
{
	if (replace_while_reading) {
		const char *line = replace_while_reading;

		replace_while_reading = NULL;
		replace(line);
	}
}

static void put(const char *path, const char *line)
{
	FILE *fp = fopen(path, "w");

	assert(fp);
	assert(fputs(line, fp) >= 0);
	assert(fclose(fp) == 0);
}

/* Write a new list next to the current one and rename it over it. */
static void replace(const char *line)
{
	put("restorecond.conf.tmp", line);
	assert(rename("restorecond.conf.tmp", list) == 0);
}

int main(void)
{
	char dir[] = "/tmp/restorecond-test-XXXXXX";
	int fd;

	assert(mkdtemp(dir));
	assert(chdir(dir) == 0);
	assert(mkdir("watched", 0700) == 0);

	/* Nothing blocks when an event is missing: the assertion fails. */
	fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	assert(fd >= 0);

	put(list, "# empty\n");
	read_config(fd, list);
	assert(watch_list_isempty());

	/* Replaced by rename: the new entry is picked up. */
	replace(entry);
	assert(watch(fd, list) == 0);
	assert(!watch_list_isempty());

	/* The new file is watched too: it is then modified in place. */
	put(list, "# empty\n");
	assert(watch(fd, list) == 0);
	assert(watch_list_isempty());

	/*
	 * Moved aside, written anew, backup removed, as some editors do.
	 * While the file is missing the list is kept.
	 */
	replace(entry);
	assert(watch(fd, list) == 0);
	assert(!watch_list_isempty());
	assert(rename(list, backup) == 0);
	assert(watch(fd, list) == 0);
	assert(!watch_list_isempty());
	put(list, "# empty\n");
	assert(unlink(backup) == 0);
	assert(watch(fd, list) == 0);
	assert(watch_list_isempty());

	/*
	 * Replaced a second time while the first replacement is read: the
	 * second one is reported and read as well.
	 */
	replace_while_reading = "# empty\n";
	replace("~/file\nwatched/file\n");
	assert(watch(fd, list) == 0);
	assert(!watch_list_isempty());
	assert(watch(fd, list) == 0);
	assert(watch_list_isempty());

	/* Its mode is changed and it is moved away: the list is kept. */
	replace(entry);
	assert(watch(fd, list) == 0);
	assert(!watch_list_isempty());
	assert(chmod(list, 0600) == 0);
	assert(rename(list, backup) == 0);
	assert(watch(fd, list) == 0);
	assert(!watch_list_isempty());
	put(list, "# empty\n");
	assert(unlink(backup) == 0);
	assert(watch(fd, list) == 0);
	assert(watch_list_isempty());

	/* Removed: the list is kept as well, and this is not fatal. */
	replace(entry);
	assert(watch(fd, list) == 0);
	assert(!watch_list_isempty());
	assert(unlink(list) == 0);
	assert(watch(fd, list) == 0);
	assert(!watch_list_isempty());

	watch_list_free(fd);
	close(fd);
	assert(rmdir("watched") == 0 && chdir("/") == 0 && rmdir(dir) == 0);
	printf("config-replace: passed\n");
	return 0;
}
