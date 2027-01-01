/*
 * Note that the restorecond(8) service build links with these functions.
 * Therefore any changes here should also be tested against that utility.
 */

#include "restore.h"
#include <dirent.h>
#include <fcntl.h>
#include <glob.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef GLOB_BRACE
#define GLOB_BRACE 0
#endif

#ifndef GLOB_TILDE
#define GLOB_TILDE 0
#endif

char **exclude_list;
static int exclude_count;

void restore_init(struct restore_opts *opts)
{
	int rc;

	struct selinux_opt selinux_opts[] = {
		{ SELABEL_OPT_VALIDATE, opts->selabel_opt_validate },
		{ SELABEL_OPT_PATH, opts->selabel_opt_path },
		{ SELABEL_OPT_DIGEST, opts->selabel_opt_digest }
	};

	opts->hnd = selabel_open(SELABEL_CTX_FILE, selinux_opts, 3);
	if (!opts->hnd) {
		perror(opts->selabel_opt_path ? opts->selabel_opt_path :
						selinux_file_context_path());
		exit(1);
	}

	opts->restorecon_flags = 0;
	opts->restorecon_flags =
		opts->nochange | opts->verbose | opts->progress |
		opts->set_specctx | opts->set_user_role | opts->add_assoc |
		opts->ignore_digest | opts->recurse | opts->userealpath |
		opts->xdev | opts->abort_on_error | opts->syslog_changes |
		opts->log_matches | opts->ignore_noent | opts->ignore_mounts |
		opts->mass_relabel | opts->conflict_error | opts->count_errors |
		opts->count_relabeled | opts->skip_multilink;

	/* Use setfiles, restorecon and restorecond own handles */
	selinux_restorecon_set_sehandle(opts->hnd);

	if (opts->rootpath) {
		rc = selinux_restorecon_set_alt_rootpath(opts->rootpath);
		if (rc) {
			fprintf(stderr,
				"selinux_restorecon_set_alt_rootpath error: %s.\n",
				strerror(errno));
			exit(-1);
		}
	}

	if (exclude_list)
		selinux_restorecon_set_exclude_list(
			(const char **)exclude_list);
}

void restore_finish(void)
{
	int i;

	if (exclude_list) {
		for (i = 0; exclude_list[i]; i++)
			free(exclude_list[i]);
		free(exclude_list);
	}
}

/* Relabel the single pathname path, taken literally (no expansion). */
int process_path(const char *path, struct restore_opts *opts, size_t nthreads,
		 long unsigned *skipped_errors, long unsigned *relabeled_files)
{
	int rc;

	rc = selinux_restorecon_parallel(path, opts->restorecon_flags,
					 nthreads);
	/* Files relabeled before a failure still count. */
	if (opts->restorecon_flags & SELINUX_RESTORECON_COUNT_RELABELED)
		*relabeled_files += selinux_restorecon_get_relabeled_files();
	if (rc < 0)
		return rc;

	if (opts->restorecon_flags & SELINUX_RESTORECON_COUNT_ERRORS)
		*skipped_errors += selinux_restorecon_get_skipped_errors();

	return 0;
}

/* Symbolic links to follow in a name that resolve_name() canonicalizes */
#define RESOLVE_MAX_LINKS 40

/*
 * Whether nobody but root and the caller can put a name into the directory
 * dirfd or take one out of it: it belongs to one of them, and no other user
 * can write to it unless it has the sticky bit.
 */
static bool private_dir(int dirfd)
{
	struct stat sb;

	if (fstatat(dirfd, "", &sb, AT_EMPTY_PATH) < 0)
		return false;
	if (sb.st_uid != 0 && sb.st_uid != geteuid())
		return false;
	return !(sb.st_mode & (S_IWGRP | S_IWOTH)) || (sb.st_mode & S_ISVTX);
}

/*
 * Canonicalize the absolute pathname name like realpath(3), but only follow
 * the symbolic links that belong to root or to the caller, and only where
 * no other user can replace them: in a directory of root or of the caller
 * that others cannot write to, or that has the sticky bit. Whoever owns or
 * can write to a directory that the name leads through can put a link
 * there, and could otherwise have any directory excluded, e.g. /etc, or
 * any file relabeled.
 * This is the rule of resolve_exclude() in fixfiles, which passes the names
 * of fixfiles_exclude_dirs on with -e: keep the two the same.
 *
 * Such a user can also exchange what is there at any time. So each name is
 * opened once, in the directory that the walk has reached and without
 * following a link, and the owner and the target are those of the link that
 * this has opened: no name is looked up a second time.
 *
 * Returns the canonical pathname, or NULL with errno set. If a link that is
 * not followed is in the way, errno is EPERM and *link is its name.
 */
static char *resolve_name(const char *name, char **link)
{
	const int dirflags = O_PATH | O_DIRECTORY | O_CLOEXEC;
	char *out = strdup("/"), *rest = strdup(name), *next = NULL;
	/* one more than a target can have, to tell one that is cut off */
	char target[PATH_MAX + 1];
	const char *p = rest;
	unsigned int links = 0;
	/* the directory out, and what a name in it has opened */
	int dirfd, fd = -1;
	struct stat sb;
	size_t len;
	ssize_t n;
	int saved;

	*link = NULL;
	dirfd = open("/", dirflags);
	if (!out || !rest)
		goto oom;
	if (dirfd < 0)
		goto err;

	for (;;) {
		p += strspn(p, "/");
		len = strcspn(p, "/");
		if (!len)
			break;

		if (len == 1 && p[0] == '.') {
			p += len;
			continue;
		}
		if (len == 2 && p[0] == '.' && p[1] == '.') {
			/* out has no symbolic links: drop its last name */
			char *slash = strrchr(out, '/');

			fd = openat(dirfd, "..", dirflags | O_NOFOLLOW);
			if (fd < 0)
				goto err;
			close(dirfd);
			dirfd = fd;
			fd = -1;
			slash[slash == out ? 1 : 0] = '\0';
			p += len;
			continue;
		}

		if (asprintf(&next, "%s/%.*s", out[1] ? out : "", (int)len, p) <
		    0) {
			next = NULL;
			goto oom;
		}
		fd = openat(dirfd, strrchr(next, '/') + 1,
			    O_PATH | O_NOFOLLOW | O_CLOEXEC);
		if (fd < 0 || fstatat(fd, "", &sb, AT_EMPTY_PATH) < 0)
			goto err;

		if (!S_ISLNK(sb.st_mode)) {
			/* A name after it fails unless this is a directory. */
			close(dirfd);
			dirfd = fd;
			fd = -1;
			free(out);
			out = next;
			next = NULL;
			p += len;
			continue;
		}

		if ((sb.st_uid != 0 && sb.st_uid != geteuid()) ||
		    !private_dir(dirfd)) {
			*link = next;
			next = NULL;
			errno = EPERM;
			goto err;
		}
		if (++links > RESOLVE_MAX_LINKS) {
			errno = ELOOP;
			goto err;
		}
		/* the target of the link that was opened and looked at */
		n = readlinkat(fd, "", target, sizeof(target));
		if (n < 0)
			goto err;
		if ((size_t)n >= sizeof(target)) {
			errno = ENAMETOOLONG;
			goto err;
		}
		target[n] = '\0';
		close(fd);
		fd = -1;
		free(next);

		/* Go on with the target, then with what follows the link. */
		if (asprintf(&next, "%s/%s", target, p + len) < 0) {
			next = NULL;
			goto oom;
		}
		free(rest);
		rest = next;
		next = NULL;
		p = rest;
		if (target[0] == '/') {
			fd = open("/", dirflags);
			if (fd < 0)
				goto err;
			close(dirfd);
			dirfd = fd;
			fd = -1;
			out[1] = '\0';
		}
	}

	close(dirfd);
	free(rest);
	return out;

oom:
	errno = ENOMEM;
err:
	saved = errno;
	if (dirfd >= 0)
		close(dirfd);
	if (fd >= 0)
		close(fd);
	free(out);
	free(rest);
	free(next);
	errno = saved;
	return NULL;
}

/*
 * Relabel the pathname path that was read from a list of names which end in
 * a null character, such as find -print0 writes for a tree. Whoever owns a
 * directory of that tree can have put a symbolic link in its place since the
 * name was listed, and realpath(3), which selinux_restorecon(3) is asked to
 * use for the other pathnames, follows every link: the name would lead to a
 * file of that user's choice anywhere, which would be relabeled. So the
 * directory of such a name is canonicalized here, by the rule of
 * resolve_name(), and selinux_restorecon(3) then opens the result without
 * following a link: a directory that is exchanged after this is refused
 * there. A name that another link is in the way of is not relabeled.
 */
int process_literal(const char *path, struct restore_opts *opts,
		    size_t nthreads, long unsigned *skipped_errors,
		    long unsigned *relabeled_files)
{
	struct restore_opts literal = *opts;
	char *name = NULL, *dir = NULL, *link = NULL, *pathname = NULL;
	const char *base;
	char *slash;
	size_t len;
	int rc = -1;

	if (!(opts->restorecon_flags & SELINUX_RESTORECON_REALPATH))
		return process_path(path, opts, nthreads, skipped_errors,
				    relabeled_files);

	if (path[0] == '/') {
		name = strdup(path);
	} else {
		char *cwd = getcwd(NULL, 0);

		if (!cwd) {
			fprintf(stderr,
				"%s:  Could not get canonical path for %s: %m\n",
				opts->progname, path);
			return -1;
		}
		if (asprintf(&name, "%s/%s", cwd, path) < 0)
			name = NULL;
		free(cwd);
	}
	if (!name)
		goto oom;

	/*
	 * The directory is all but the last name, as for realpath(3) in
	 * selinux_restorecon(3): the file itself is not followed if it is a
	 * link. A name that ends in "." or ".." has no such last name.
	 */
	len = strlen(name);
	while (len > 1 && name[len - 1] == '/')
		name[--len] = '\0';
	slash = strrchr(name, '/');
	base = slash + 1;
	if (!*base || !strcmp(base, ".") || !strcmp(base, "..")) {
		base = NULL;
		dir = resolve_name(name, &link);
	} else {
		*slash = '\0';
		dir = resolve_name(slash == name ? "/" : name, &link);
	}
	if (!dir) {
		if (errno == ENOMEM)
			goto oom;
		if (link) {
			fprintf(stderr,
				"%s:  %s is a symbolic link that another user owns or can replace: not relabeling %s\n",
				opts->progname, link, path);
		} else if (errno == ENOENT &&
			   (opts->restorecon_flags &
			    SELINUX_RESTORECON_IGNORE_NOENTRY)) {
			/* missing parent directory */
			rc = 0;
		} else {
			fprintf(stderr,
				"%s:  Could not get canonical path for %s: %m\n",
				opts->progname, path);
		}
		goto out;
	}

	if (!base)
		pathname = strdup(dir);
	else if (asprintf(&pathname, "%s/%s", dir[1] ? dir : "", base) < 0)
		pathname = NULL;
	if (!pathname)
		goto oom;

	literal.restorecon_flags &= ~SELINUX_RESTORECON_REALPATH;
	rc = process_path(pathname, &literal, nthreads, skipped_errors,
			  relabeled_files);
	goto out;

oom:
	fprintf(stderr, "%s:  Out of memory\n", opts->progname);
out:
	free(name);
	free(dir);
	free(link);
	free(pathname);
	return rc;
}

/*
 * With GLOB_PERIOD a wildcard matches the names "." and ".." as well, and
 * the match of ".." is the parent directory: "*" would relabel the tree
 * around the current directory. Only a "." or ".." that is written in the
 * name is meant.
 */
#ifdef GLOB_ALTDIRFUNC
/*
 * Have glob(3) read the directories through these functions, which leave
 * the two names out. It does not read a directory for a part of the name
 * that has no wildcard, so that one is found as before.
 */
static void *glob_opendir(const char *name)
{
	return opendir(name);
}

static struct dirent *glob_readdir(void *dir)
{
	struct dirent *entry;

	do {
		entry = readdir(dir);
	} while (entry && (strcmp(entry->d_name, ".") == 0 ||
			   strcmp(entry->d_name, "..") == 0));

	return entry;
}

static void glob_closedir(void *dir)
{
	closedir(dir);
}

static int glob_lstat(const char *restrict path, struct stat *restrict sb)
{
	return lstat(path, sb);
}

static int glob_stat(const char *restrict path, struct stat *restrict sb)
{
	return stat(path, sb);
}

static int glob_flags(glob_t *globbuf)
{
	globbuf->gl_opendir = glob_opendir;
	globbuf->gl_readdir = glob_readdir;
	globbuf->gl_closedir = glob_closedir;
	globbuf->gl_lstat = glob_lstat;
	globbuf->gl_stat = glob_stat;

	return GLOB_ALTDIRFUNC;
}

static bool glob_matched_dot(const char *name __attribute__((unused)),
			     const char *path __attribute__((unused)))
{
	return false;
}
#else
static int glob_flags(glob_t *globbuf __attribute__((unused)))
{
	return 0;
}

/*
 * Without a way to keep the two names from glob(3), go by the spelling:
 * a path that ends in one of them and is not the name as it was given.
 */
static bool glob_matched_dot(const char *name, const char *path)
{
	const char *last = strrchr(path, '/');

	last = last ? last + 1 : path;

	return (strcmp(last, ".") == 0 || strcmp(last, "..") == 0) &&
	       strcmp(name, path) != 0;
}
#endif

int process_glob(char *name, struct restore_opts *opts, size_t nthreads,
		 long unsigned *skipped_errors, long unsigned *relabeled_files)
{
	glob_t globbuf;
	size_t i, taken = 0;
	int rc, errors, flags;

	memset(&globbuf, 0, sizeof(globbuf));
	flags = glob_flags(&globbuf);

	errors = glob(name,
		      GLOB_TILDE | GLOB_PERIOD | GLOB_NOCHECK | GLOB_BRACE |
			      flags,
		      NULL, &globbuf);
	if (errors)
		return errors;

	for (i = 0; i < globbuf.gl_pathc; i++) {
		if (glob_matched_dot(name, globbuf.gl_pathv[i]))
			continue;
		taken++;
		rc = process_path(globbuf.gl_pathv[i], opts, nthreads,
				  skipped_errors, relabeled_files);
		if (rc < 0)
			errors = rc;
	}

	/* Nothing else matched: take the name as it is, as GLOB_NOCHECK does. */
	if (!taken) {
		rc = process_path(name, opts, nthreads, skipped_errors,
				  relabeled_files);
		if (rc < 0)
			errors = rc;
	}

	globfree(&globbuf);

	return errors;
}

void add_exclude(const char *directory)
{
	char **tmp_list;

	if (directory == NULL || directory[0] != '/') {
		fprintf(stderr, "Full path required for exclude: %s.\n",
			directory);
		exit(-1);
	}

	/* Add another two entries, one for directory, and the other to
	 * terminate the list.
	 */
	tmp_list = realloc(exclude_list, sizeof(char *) * (exclude_count + 2));
	if (!tmp_list) {
		fprintf(stderr, "realloc failed while excluding %s.\n",
			directory);
		exit(-1);
	}
	exclude_list = tmp_list;

	exclude_list[exclude_count] = strdup(directory);
	if (!exclude_list[exclude_count]) {
		fprintf(stderr, "strdup failed while excluding %s.\n",
			directory);
		exit(-1);
	}
	exclude_count++;
	exclude_list[exclude_count] = NULL;
}

/*
 * Exclude a directory. The excluded directories are matched as strings against
 * the pathnames to label, which SELINUX_RESTORECON_REALPATH canonicalizes, so
 * exclude the canonical name as well.
 */
void exclude_directory(const char *progname, const char *arg)
{
	char *resolved, *link;

	add_exclude(arg);

	resolved = resolve_name(arg, &link);
	if (!resolved && errno == ENOMEM) {
		fprintf(stderr, "%s:  out of memory while excluding %s\n",
			progname, arg);
		exit(-1);
	}
	if (link)
		fprintf(stderr,
			"%s:  %s is a symbolic link that another user owns or can replace: not excluding the directory that %s leads to\n",
			progname, link, arg);
	if (resolved && strcmp(resolved, arg) != 0)
		add_exclude(resolved);
	free(resolved);
	free(link);
}
