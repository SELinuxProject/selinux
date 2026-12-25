#define _GNU_SOURCE
#include <sys/inotify.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <ctype.h>
#include <sys/types.h>
#include <syslog.h>
#include "restore.h"
#include <glob.h>
#include <libgen.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#ifdef __NR_openat2
#include <linux/openat2.h>
#endif
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <dirent.h>
#include <selinux/selinux.h>
#include "restorecond.h"
#include "stringslist.h"
#include "utmpwatcher.h"

#ifndef GLOB_TILDE
#define GLOB_TILDE 0
#endif

/* size of the event structure, not counting name */
#define EVENT_SIZE (sizeof(struct inotify_event))
/* reasonable guess as to size of 1024 events */
#define BUF_LEN (1024 * (EVENT_SIZE + 16))

struct watchList {
	struct watchList *next;
	int wd;
	char *dir;
	struct stringsList *files;
};
static struct watchList *firstDir = NULL;

int watch_list_isempty(void)
{
	return firstDir == NULL;
}

static int open_final(int dfd, const char *name, struct stat *sb)
{
	int fd;

	if (name)
		fd = openat(dfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
	else
		fd = fcntl(dfd, F_DUPFD_CLOEXEC, 0);
	if (fd < 0)
		return -1;

	if (fstat(fd, sb) < 0) {
		close(fd);
		return -1;
	}

	return fd;
}

static int safe_open(const char *path, struct stat *sb)
{
	char *copy, *cur, *slash;
	int dfd, nfd;

	if (!path || path[0] == '\0') {
		errno = ENOENT;
		return -1;
	}

#ifdef __NR_openat2
	struct open_how how = {
		.flags = O_PATH | O_NOFOLLOW | O_CLOEXEC,
		.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
	};

	nfd = syscall(__NR_openat2, AT_FDCWD, path, &how, sizeof(how));
	if (nfd >= 0) {
		if (fstat(nfd, sb) < 0) {
			close(nfd);
			return -1;
		}
		return nfd;
	}

	/* A seccomp filter that predates openat2 may deny it with EPERM. */
	if (errno != ENOSYS && errno != EINVAL && errno != EPERM)
		return -1;
#endif

	copy = strdup(path);
	if (!copy)
		return -1;

	if (copy[0] == '/') {
		dfd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
		cur = copy + 1;
	} else {
		dfd = open(".", O_PATH | O_DIRECTORY | O_CLOEXEC);
		cur = copy;
	}
	if (dfd < 0) {
		free(copy);
		return -1;
	}

	while (*cur == '/')
		cur++;

	while (*cur != '\0') {
		slash = strchr(cur, '/');
		if (slash) {
			*slash = '\0';
			char *next = slash + 1;
			while (*next == '/')
				next++;
			if (*next != '\0') {
				nfd = openat(dfd, cur,
					     O_PATH | O_NOFOLLOW | O_DIRECTORY |
						     O_CLOEXEC);
				close(dfd);
				if (nfd < 0) {
					free(copy);
					return -1;
				}
				dfd = nfd;
				cur = next;
				continue;
			}
		}

		nfd = open_final(dfd, cur, sb);
		close(dfd);
		free(copy);
		return nfd;
	}

	nfd = open_final(dfd, NULL, sb);
	close(dfd);
	free(copy);
	return nfd;
}

static void *nofollow_opendir(const char *name)
{
	struct stat sb;
	int fd, rdfd;

	fd = safe_open(name, &sb);
	if (fd < 0)
		return NULL;

	if (!S_ISDIR(sb.st_mode)) {
		close(fd);
		errno = ENOTDIR;
		return NULL;
	}

	rdfd = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	close(fd);
	if (rdfd < 0)
		return NULL;
	return fdopendir(rdfd);
}

static struct dirent *nofollow_readdir(void *d)
{
	return readdir((DIR *)d);
}

static void nofollow_closedir(void *d)
{
	closedir((DIR *)d);
}

static int nofollow_lstat(const char *path, struct stat *sb)
{
	return lstat(path, sb);
}

/*
 * Return whether path has a "." or ".." component. The file such a path
 * leads to is not the one whose label file_contexts is asked for: for
 * /etc/../home/user/file, that is the label of a file in /etc.
 */
static int has_dot_component(const char *path)
{
	while (*path) {
		size_t len = strcspn(path, "/");

		if (len && len <= 2 && path[0] == '.' && path[len - 1] == '.')
			return 1;
		path += len;
		path += strspn(path, "/");
	}
	return 0;
}

/*
 * Return a copy of name with its control characters written as \ooo, as
 * the messages of libselinux are written: the name of a file can hold a
 * newline, and with it a line of the choosing of whoever made the file.
 */
static char *escape_name(const char *name)
{
	char *buf, *p;

	buf = calloc(strlen(name) + 1, 4);
	if (!buf)
		exitApp("Out of Memory");

	for (p = buf; *name; name++) {
		unsigned char c = (unsigned char)*name;

		if (c < 0x20 || c == 0x7f)
			p += sprintf(p, "\\%03o", c);
		else
			*p++ = (char)c;
	}
	return buf;
}

/* Tell the user or the system log that path could not be dealt with. */
static void report(const char *what, const char *path, const char *why)
{
	char *name = escape_name(path);

	if (!run_as_user)
		syslog(LOG_ERR, "%s (%s) %s\n", what, name, why);
	else
		fprintf(stderr, "%s (%s) %s\n", what, name, why);
	free(name);
}

void watch_list_add(int fd, const char *path)
{
	char procfd[32];
	struct stat sb;
	int dirfd;
	struct watchList *ptr = NULL;
	size_t i = 0;
	struct watchList *prev = NULL;
	glob_t globbuf;
	char *xb = strdup(path);
	if (!xb)
		exitApp("Out of Memory");
	char *xd = strdup(path);
	if (!xd)
		exitApp("Out of Memory");
	char *file = basename(xb);
	char *dir = dirname(xd);
	ptr = firstDir;

	/*
	 * The home directory of a user is part of the path, and whoever
	 * maintains the account chooses it.
	 */
	if (strchr(path, '/') && has_dot_component(dir)) {
		report("Unable to watch", path, ". or .. in the path");
		free(xb);
		free(xd);
		return;
	}

	while (ptr != NULL) {
		if (strcmp(dir, ptr->dir) == 0) {
			strings_list_add(&ptr->files, file);
			goto end;
		}
		prev = ptr;
		ptr = ptr->next;
	}
	ptr = calloc(1, sizeof(struct watchList));

	if (!ptr)
		exitApp("Out of Memory");

	dirfd = safe_open(dir, &sb);
	if (dirfd < 0 || !S_ISDIR(sb.st_mode)) {
		if (dirfd >= 0) {
			close(dirfd);
			errno = ENOTDIR;
		}
		ptr->wd = -1;
	} else {
		snprintf(procfd, sizeof(procfd), "/proc/self/fd/%d", dirfd);
		ptr->wd =
			inotify_add_watch(fd, procfd, IN_CREATE | IN_MOVED_TO);
		close(dirfd);
	}

	if (ptr->wd == -1) {
		const char *why = strerror(errno);

		free(ptr);
		report("Unable to watch", path, why);
		goto end;
	}

	ptr->dir = strdup(dir);
	if (!ptr->dir)
		exitApp("Out of Memory");

	strings_list_add(&ptr->files, file);
	if (prev)
		prev->next = ptr;
	else
		firstDir = ptr;

	if (debug_mode)
		printf("%d: Dir=%s, File=%s\n", ptr->wd, ptr->dir, file);

end:
	restore_refresh(&r_opts);

	/*
	 * Relabel what is there now. The directory is watched by this point,
	 * so nothing created during the scan is missed.
	 */
	memset(&globbuf, 0, sizeof(globbuf));
	globbuf.gl_opendir = nofollow_opendir;
	globbuf.gl_readdir = nofollow_readdir;
	globbuf.gl_closedir = nofollow_closedir;
	globbuf.gl_lstat = nofollow_lstat;
	globbuf.gl_stat = nofollow_lstat; /* never follow symlinks */
	if (glob(path, GLOB_TILDE | GLOB_PERIOD | GLOB_ALTDIRFUNC, NULL,
		 &globbuf) == 0) {
		for (i = 0; i < globbuf.gl_pathc; i++) {
			const char *p = globbuf.gl_pathv[i];

			/* a pattern can match "." and ".." anywhere */
			if (has_dot_component(p))
				continue;
			if (selinux_restorecon(p, r_opts.restorecon_flags) <
			    0) {
				if (errno != ENOENT)
					report("Unable to relabel", p,
					       strerror(errno));
			}
		}
		globfree(&globbuf);
	}

	free(xb);
	free(xd);
	return;
}

/*
   A file was in a direcroty has been created. This function checks to
   see if it is one that we are watching.
*/

int watch_list_find(int wd, const char *file)
{
	struct watchList *ptr = NULL;

	ptr = firstDir;

	if (debug_mode) {
		char *name = escape_name(file);

		printf("%d: File=%s\n", wd, name);
		free(name);
	}
	while (ptr != NULL) {
		if (ptr->wd == wd) {
			int exact = 0;
			if (strings_list_find(ptr->files, file, &exact) == 0) {
				char *path = NULL;
				if (asprintf(&path, "%s/%s", ptr->dir, file) <
				    0)
					exitApp("Error allocating memory.");

				restore_refresh(&r_opts);

				if (selinux_restorecon(
					    path, r_opts.restorecon_flags) <
				    0) {
					if (errno != ENOENT)
						report("Unable to relabel",
						       path, strerror(errno));
				}

				free(path);
				return 0;
			}
			if (debug_mode)
				strings_list_print(ptr->files);

			/* Not found in this directory */
			return -1;
		}
		ptr = ptr->next;
	}
	/* Did not find a directory */
	return -1;
}

void watch_list_free(int fd)
{
	struct watchList *ptr = NULL;
	struct watchList *prev = NULL;
	ptr = firstDir;

	while (ptr != NULL) {
		inotify_rm_watch(fd, ptr->wd);
		strings_list_free(ptr->files);
		free(ptr->dir);
		prev = ptr;
		ptr = ptr->next;
		free(prev);
	}
	firstDir = NULL;
}

/*
   Inotify watch loop
*/
int watch(int fd, const char *watch_file)
{
	char buf[BUF_LEN];
	int len, i = 0;

	len = read(fd, buf, BUF_LEN);
	if (len < 0) {
		if (terminate == 0) {
			syslog(LOG_ERR, "Read error (%s)", strerror(errno));
			return 0;
		}
		syslog(LOG_INFO, "terminated");
		return -1;
	} else if (!len)
		/* BUF_LEN too small? */
		return -1;
	while (i < len) {
		struct inotify_event *event;
		event = (struct inotify_event *)&buf[i];
		if (debug_mode)
			printf("wd=%d mask=%u cookie=%u len=%u\n", event->wd,
			       event->mask, event->cookie, event->len);
		if (event->mask & IN_Q_OVERFLOW) {
			/*
			 * The kernel dropped events, and any of them may have
			 * been for a watched file, the watch list or utmp.
			 * Forget the logged in users so that utmp is read
			 * again and reread the watch list, which relabels
			 * every file on it. The rest of the buffer was queued
			 * before that scan.
			 */
			utmpwatcher_free();
			read_config(fd, watch_file);
			break;
		}
		if (event->mask & ~IN_IGNORED) {
			if (event->wd == master_wd)
				read_config(fd, watch_file);
			else {
				switch (utmpwatcher_handle(fd, event->wd)) {
				case -1: /* Message was not for utmpwatcher */
					if (event->len)
						watch_list_find(event->wd,
								event->name);
					break;
				case 1: /* utmp has changed need to reload */
					read_config(fd, watch_file);
					break;

				default: /* No users logged in or out */
					break;
				}
			}
		}

		i += EVENT_SIZE + event->len;
	}
	return 0;
}

/*
 * The home directory of the user that this instance runs for, without the
 * symbolic links that the path of the account goes through, as /home when
 * it is a link to /srv/home. The "~" entries are opened without following
 * links, and are labeled by the path that they are opened by, as restorecon
 * labels a file by its real path. Returns @dir itself when it cannot be
 * resolved, and NULL without memory.
 */
char *watch_homedir(const char *dir)
{
	char *path = realpath(dir, NULL);

	return path ? path : strdup(dir);
}

static void process_config(int fd, FILE *cfg)
{
	char *line_buf = NULL;
	size_t len = 0;

	while (getline(&line_buf, &len, cfg) > 0) {
		char *buffer = line_buf;
		while (isspace((unsigned char)*buffer))
			buffer++;
		if (buffer[0] == '#')
			continue;
		int l = strlen(buffer) - 1;
		if (l <= 0)
			continue;
		if (buffer[l] == '\n')
			buffer[l] = 0;
		if (buffer[0] == '~') {
			if (run_as_user) {
				char *ptr = NULL;
				if (asprintf(&ptr, "%s%s", homedir,
					     &buffer[1]) < 0)
					exitApp("Error allocating memory.");

				watch_list_add(fd, ptr);
				free(ptr);
			} else {
				utmpwatcher_add(fd, &buffer[1]);
			}
		} else {
			watch_list_add(fd, buffer);
		}
	}
	free(line_buf);
}

/*
   Read config file ignoring Comment lines
   Files specified one per line.  Files with "~" will be expanded to the logged in users
   homedirs.
*/

void read_config(int fd, const char *watch_file_path)
{
	FILE *cfg = NULL;
	int have_list = master_wd != -1;
	int wd;

	if (debug_mode)
		printf("Read Config\n");

	/*
	 * A file that replaces the list by rename(2) is reported on the old
	 * file as IN_ATTRIB, for its link count, and IN_DELETE_SELF, and a
	 * list that is moved away as IN_MOVE_SELF: none of them is IN_MODIFY.
	 * Watch the file that is at the path now before it is read, so that
	 * a change that is made while the files of the list are relabeled is
	 * reported too.
	 */
	wd = inotify_add_watch(fd, watch_file_path,
			       IN_MODIFY | IN_ATTRIB | IN_MOVE_SELF |
				       IN_DELETE_SELF | IN_DONT_FOLLOW);
	if (wd == -1) {
		/*
		 * The list was moved away or removed, as by an editor that
		 * is about to write a new one: keep the current list, and
		 * the watch on the old file if there still is one.
		 */
		if (have_list && errno == ENOENT)
			return;
		perror(watch_file_path);
		exitApp("Error watching config file.");
	}
	if (have_list && master_wd != wd)
		inotify_rm_watch(fd, master_wd);
	master_wd = wd;

	cfg = fopen(watch_file_path, "r");
	if (!cfg) {
		if (have_list && errno == ENOENT)
			return;
		perror(watch_file_path);
		exitApp("Error reading config file");
	}
	watch_list_free(fd);
	process_config(fd, cfg);
	fclose(cfg);
}
