/*
 * Authors: Dan Walsh <dwalsh@redhat.com>
 * Authors: Thomas Liu <tliu@fedoraproject.org>
 */

#define _GNU_SOURCE
#include <stdbool.h>
#include <signal.h>
#include <sys/fsuid.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <syslog.h>
#include <sys/mount.h>
#ifdef __NR_openat2
#include <linux/openat2.h>
#endif
#include <linux/posix_acl.h>
#include <linux/posix_acl_xattr.h>
#include <endian.h>
#include <pwd.h>
#include <sched.h>
#include <string.h>
#include <stdio.h>
#include <regex.h>
#include <unistd.h>
#include <stdlib.h>
#include <cap-ng.h>
#include <getopt.h> /* for getopt_long() form of getopt() */
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>

#include <selinux/selinux.h>
#include <selinux/context.h> /* for context-mangling functions */
#include <dirent.h>

#ifdef USE_NLS
#include <locale.h> /* for setlocale() */
#include <libintl.h> /* for gettext() */
#define _(msgid) gettext(msgid)
#else
#define _(msgid) (msgid)
#endif

#ifndef MS_REC
#define MS_REC 1 << 14
#endif

#ifndef MS_SLAVE
#define MS_SLAVE 1 << 19
#endif

#ifndef PACKAGE
#define PACKAGE \
	"policycoreutils" /* the name of this package lang translation */
#endif

#define DEFAULT_PATH "/usr/bin:/bin"
#define USAGE_STRING \
	_("USAGE: seunshare [ -v ] [ -C ] [ -k ] [ -t tmpdir ] [ -h homedir ] \
[ -r runuserdir ] [ -P pipewiresocket ] [ -W waylandsocket ] [ -Z CONTEXT ] -- executable [args] ")

#define strdup_or_err(args, index, src)    \
	do {                               \
		args[index] = strdup(src); \
		if (!args[index])          \
			goto err;          \
	} while (0)

static int verbose = 0;
static volatile sig_atomic_t child = 0;

static capng_select_t cap_set = CAPNG_SELECT_CAPS;

/**
 * This function will drop all capabilities.
 */
static int drop_caps(void)
{
	if (capng_have_capabilities(cap_set) == CAPNG_NONE)
		return 0;
	capng_clear(cap_set);
	if (capng_lock() == -1 || capng_apply(cap_set) == -1) {
		fprintf(stderr, _("Failed to drop all capabilities\n"));
		return -1;
	}
	return 0;
}

/**
 * This function will drop all privileges.
 */
static int drop_privs(uid_t uid)
{
	if (drop_caps() == -1 || setresuid(uid, uid, uid) == -1) {
		fprintf(stderr, _("Failed to drop privileges\n"));
		return -1;
	}
	return 0;
}

/**
 * If the user sends a siginto to seunshare, kill the child's session
 */
static void handler(int sig)
{
	if (child > 0)
		kill(-(pid_t)child, sig);
}

/**
 * Take care of any signal setup.
 */
static int set_signal_handles(void)
{
	sigset_t empty;

	/* Empty the signal mask in case someone is blocking a signal */
	if (sigemptyset(&empty)) {
		fprintf(stderr, _("Unable to obtain empty signal set\n"));
		return -1;
	}

	(void)sigprocmask(SIG_SETMASK, &empty, NULL);

	/* Terminate on SIGHUP */
	if (signal(SIGHUP, SIG_DFL) == SIG_ERR) {
		perror(_("Unable to set SIGHUP handler"));
		return -1;
	}

	if (signal(SIGINT, handler) == SIG_ERR) {
		perror(_("Unable to set SIGINT handler"));
		return -1;
	}

	if (signal(SIGCHLD, SIG_DFL) == SIG_ERR) {
		perror(_("Unable to set SIGCHLD handler"));
		return -1;
	}

	return 0;
}

#define status_to_retval(status, retval)                   \
	do {                                               \
		if ((status) == -1)                        \
			retval = -1;                       \
		else if (WIFEXITED((status)))              \
			retval = WEXITSTATUS((status));    \
		else if (WIFSIGNALED((status)))            \
			retval = 128 + WTERMSIG((status)); \
		else                                       \
			retval = -1;                       \
	} while (0)

static int wait_for_sandbox(void)
{
	pid_t pid = child;
	siginfo_t info;
	int rc, status;

	/* Keep the process group reserved while forwarding signals. */
	do {
		rc = waitid(P_PID, pid, &info, WEXITED | WNOWAIT);
	} while (rc < 0 && errno == EINTR);
	child = 0;
	if (rc < 0)
		return -1;
	do {
		rc = waitpid(pid, &status, 0);
	} while (rc < 0 && errno == EINTR);
	if (rc < 0)
		return -1;
	status_to_retval(status, status);
	return status;
}

/**
 * Spawn external command with dropped privileges. If @cwd_fd is not -1,
 * the command is run with that directory as its working directory.
 */
static int spawn_command(char **cmd, uid_t uid, int cwd_fd)
{
	int childpid;
	int status = -1;

	if (verbose > 1)
		printf("spawn_command: %s\n", cmd[0]);

	childpid = fork();
	if (childpid == -1) {
		perror(_("Unable to fork"));
		return status;
	}

	if (childpid == 0) {
		if (drop_privs(uid) != 0)
			exit(-1);

		if (cwd_fd >= 0 && fchdir(cwd_fd) < 0) {
			perror(_("Unable to change working directory"));
			exit(-1);
		}

		status = execv(cmd[0], cmd);
		exit(status);
	}

	waitpid(childpid, &status, 0);
	status_to_retval(status, status);
	return status;
}

static int rsynccmd(const char *src, const char *dst, char ***cmd);

/*
 * Copy what is in the directory src_fd, which is src, to dst with rsync.
 *
 * The directory is read by the process that becomes rsync, once it has
 * dropped all privileges and is in that directory. With CAP_SYS_PTRACE, a
 * directory like /proc/PID/map_files lists for seunshare what it does not
 * list for the caller, and each name is an argument of a command that the
 * caller can read.
 */
static int copy_in(int src_fd, const char *src, const char *dst, uid_t uid)
{
	char **cmd = NULL;
	int childpid;
	int status = -1;

	childpid = fork();
	if (childpid == -1) {
		perror(_("Unable to fork"));
		return status;
	}

	if (childpid == 0) {
		if (drop_privs(uid) != 0)
			exit(-1);

		if (fchdir(src_fd) < 0) {
			perror(_("Unable to change working directory"));
			exit(-1);
		}

		if (rsynccmd(src, dst, &cmd) < 0)
			exit(-1);

		if (verbose > 1)
			printf("spawn_command: %s\n", cmd[0]);

		status = execv(cmd[0], cmd);
		exit(status);
	}

	waitpid(childpid, &status, 0);
	status_to_retval(status, status);
	return status;
}

/**
 * Check file/directory ownership, struct stat * must be passed to the
 * functions.
 */
static int check_owner_uid(uid_t uid, const char *file, struct stat *st)
{
	if (S_ISLNK(st->st_mode)) {
		fprintf(stderr, _("Error: %s must not be a symbolic link\n"),
			file);
		return -1;
	}
	if (st->st_uid != uid) {
		fprintf(stderr, _("Error: %s not owned by UID %d\n"), file,
			uid);
		return -1;
	}
	return 0;
}

static int check_owner_gid(gid_t gid, const char *file, struct stat *st)
{
	if (S_ISLNK(st->st_mode)) {
		fprintf(stderr, _("Error: %s must not be a symbolic link\n"),
			file);
		return -1;
	}
	if (st->st_gid != gid) {
		fprintf(stderr, _("Error: %s not owned by GID %d\n"), file,
			gid);
		return -1;
	}
	return 0;
}

/**
 * Open directory with O_DIRECTORY|O_NOFOLLOW and return its fd
 * and fstat() results. The returned fd and its /proc/self/fd/N
 * path can be used for all subsequent operations on the directory.
 * NB Any non-final components in the @dir pathname are resolved
 * as usual but will be checked against the fsuid of the caller.
 */
static int pin_dir(const char *dir, struct stat *st_out)
{
	int fd = -1;
	struct stat sb;

#ifdef __NR_openat2
	struct open_how how = {
		.flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
		.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
	};

	fd = syscall(__NR_openat2, AT_FDCWD, dir, &how, sizeof(how));
	if (fd < 0 && (errno == ENOSYS || errno == EINVAL))
#endif
		fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, _("Failed to open %s: %m\n"), dir);
		return -1;
	}

	if (fstat(fd, &sb) < 0) {
		fprintf(stderr, _("Failed to stat %s: %m\n"), dir);
		close(fd);
		return -1;
	}

	if (st_out)
		*st_out = sb;
	return fd;
}

/**
 * Return an O_PATH fd for the /var/tmp mount point, which root may have made
 * a symbolic link. The path is walked one name at a time, so that root alone
 * decides where it ends: once a name is looked up in a directory that someone
 * other than root can write to, with or without the sticky bit, no further
 * link and no ".." is followed. Root owning a link found there means nothing,
 * since moving a link only takes write access to the directories around it.
 */
#define VAR_TMP_MAXLINKS 40
static int pin_var_tmp(void)
{
	char first[] = "tmp", target[PATH_MAX];
	char *path = NULL, *rest = first, *next_path;
	const char *name;
	struct stat sb;
	bool trusted = true, up;
	int fd, next_fd, links = 0;
	ssize_t len;

	fd = open("/var", O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		goto err;

	while ((name = strsep(&rest, "/")) != NULL) {
		if (!name[0])
			continue;
		if (fstat(fd, &sb) < 0)
			goto err;

		up = !strcmp(name, "..");
		if (!up &&
		    (sb.st_uid != 0 || (sb.st_mode & (S_IWGRP | S_IWOTH))))
			trusted = false;

		len = readlinkat(fd, name, target, sizeof(target) - 1);
		if (!trusted && (up || len >= 0)) {
			fprintf(stderr,
				_("Error: /var/tmp goes through %s inside a directory that is writable by users other than root\n"),
				name);
			goto out;
		}
		if (len >= 0) {
			if (++links > VAR_TMP_MAXLINKS) {
				errno = ELOOP;
				goto err;
			}
			target[len] = '\0';
			if (asprintf(&next_path, "%s/%s", target,
				     rest ? rest : "") == -1)
				goto err;
			free(path);
			rest = path = next_path;
			if (target[0] != '/')
				continue;
			name = "/";
		}

		next_fd = openat(fd, name,
				 O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (next_fd < 0)
			goto err;
		close(fd);
		fd = next_fd;
	}

	free(path);
	return fd;
err:
	perror(_("Failed to open /var/tmp"));
out:
	if (fd >= 0)
		close(fd);
	free(path);
	return -1;
}

/**
 * This function checks to see if the shell is known in /etc/shells.
 * If so, it returns true. On error or illegal shell, it returns false.
 */
static bool verify_shell(const char *shell_name)
{
	bool found = false;
	const char *buf;

	if (!(shell_name && shell_name[0]))
		return found;

	while ((buf = getusershell()) != NULL) {
		/* ignore comments */
		if (*buf == '#')
			continue;

		/* check the shell skipping newline char */
		if (!strcmp(shell_name, buf)) {
			found = true;
			break;
		}
	}
	endusershell();
	return found;
}

/**
 * Bind-mount directory @src (using @src_fd) on directory @dst (using @dst_fd),
 * applying @bind_flags for the initial bind mount and @sec_flags if
 * non-zero via remount.
 */
static int seunshare_mount(const char *src, int src_fd, const char *dst,
			   int dst_fd, int bind_flags, int sec_flags)
{
	char srcprocfd[32], dstprocfd[32];

	bind_flags |= MS_BIND;

	if (verbose)
		printf(_("Mounting %s on %s\n"), src, dst);

	snprintf(srcprocfd, sizeof(srcprocfd), "/proc/self/fd/%d", src_fd);
	snprintf(dstprocfd, sizeof(dstprocfd), "/proc/self/fd/%d", dst_fd);

	/* bind mount directory */
	if (mount(srcprocfd, dstprocfd, NULL, bind_flags, NULL) < 0) {
		fprintf(stderr, _("Failed to mount %s on %s: %m\n"), src, dst);
		return -1;
	}

	/*
	 * Remount with security flags set - requires use of dst path again.
	 * Revisit when we migrate to open_tree()/move_mount().
	 */
	if (sec_flags && mount(NULL, dst, NULL,
			       MS_BIND | MS_REMOUNT | sec_flags, NULL) < 0) {
		fprintf(stderr, _("Failed to remount %s: %m\n"), dst);
		return -1;
	}

	return 0;
}

/**
 * Bind-mount a socket named @src_name in directory @src_dirfd on
 * a file named @dst_name in directory @dst_dirfd, creating @dst_name
 * if it doesn't already exist.
 */
static int seunshare_mount_file(uid_t uid, int src_dirfd, const char *src_name,
				int dst_dirfd, const char *dst_name)
{
	char srcprocfd[32], dstprocfd[32];
	int src_fd = -1, dst_fd = -1, rc = -1;
	struct stat sb;

	if (verbose)
		printf(_("Mounting %s on %s\n"), src_name, dst_name);

	src_fd = openat(src_dirfd, src_name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
	if (src_fd < 0) {
		fprintf(stderr, _("Failed to open %s: %m\n"), src_name);
		goto out;
	}

	if (fstat(src_fd, &sb) < 0) {
		fprintf(stderr, _("Failed to stat %s: %m\n"), src_name);
		goto out;
	}
	if (check_owner_uid(uid, src_name, &sb))
		goto out;
	/*
	 * A directory would be mounted without the mounts below it, and show
	 * what those mounts hide or make read-only.
	 */
	if (!S_ISSOCK(sb.st_mode)) {
		fprintf(stderr, _("Error: %s is not a socket\n"), src_name);
		goto out;
	}

	dst_fd = openat(dst_dirfd, dst_name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
	if (dst_fd < 0 && errno == ENOENT)
		dst_fd = openat(dst_dirfd, dst_name,
				O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
					O_CLOEXEC,
				0600);
	if (dst_fd < 0) {
		fprintf(stderr, _("Failed to open/create %s: %m\n"), dst_name);
		goto out;
	}

	if (fstat(dst_fd, &sb) < 0) {
		fprintf(stderr, _("Failed to stat %s: %m\n"), dst_name);
		goto out;
	}
	if (check_owner_uid(uid, dst_name, &sb))
		goto out;

	snprintf(srcprocfd, sizeof(srcprocfd), "/proc/self/fd/%d", src_fd);
	snprintf(dstprocfd, sizeof(dstprocfd), "/proc/self/fd/%d", dst_fd);

	/* mount file */
	if (mount(srcprocfd, dstprocfd, NULL, MS_BIND, NULL) < 0) {
		fprintf(stderr, _("Failed to mount %s on %s: %m\n"), src_name,
			dst_name);
		goto out;
	}

	rc = 0;
out:
	if (src_fd >= 0)
		close(src_fd);
	if (dst_fd >= 0)
		close(dst_fd);
	return rc;
}

static void free_args(char **args)
{
	char **args_p = args;
	if (!args)
		return;
	while (*args_p != NULL) {
		free(*args_p);
		args_p++;
	}
	free(args);
}

/**
 * Build the rsync command that copies all files in directory @src to @dst.
 * @src is a name supplied by the user: pin it again, check against @src_st
 * that it still is the directory that was validated, and list the files
 * using that fd.
 */
/*
 * Build the rsync command that copies what is in the current directory,
 * which is src, to dst. The names are relative to the current directory:
 * rsync is to copy from the directory that was checked, and not from what
 * the name of that directory leads to by the time rsync looks it up.
 */
static int rsynccmd(const char *src, const char *dst, char ***cmd)
{
	char **args;
	struct dirent *entry;
	DIR *dir;
	size_t capacity, index;

	dir = opendir(".");
	if (!dir) {
		fprintf(stderr, _("Failed to open %s: %m\n"), src);
		return -1;
	}

	/* rsync -trlHDq -- <file list> dst NULL */
	capacity = 16;
	*cmd = calloc(capacity, sizeof(char *));
	if (!*cmd) {
		fprintf(stderr, _("Out of memory\n"));
		closedir(dir);
		return -1;
	}

	args = *cmd;
	strdup_or_err(args, 0, "/usr/bin/rsync");
	strdup_or_err(args, 1, "-trlHDq");
	strdup_or_err(args, 2, "--");

	/*
	 * One checked pass: readdir() returns NULL both at the end of the
	 * directory and on a read error.  An error must abort, or rsync
	 * runs on a truncated list and the copy back with --delete later
	 * removes from the original directory what the list missed.
	 */
	index = 3;
	errno = 0;
	while ((entry = readdir(dir)) != NULL) {
		if (strcmp(entry->d_name, ".") == 0 ||
		    strcmp(entry->d_name, "..") == 0) {
			errno = 0;
			continue;
		}
		if (index + 3 > capacity) { /* room for entry, dst, NULL */
			char **resized;

			if (capacity > SIZE_MAX / 2 / sizeof(char *))
				goto err;
			resized = realloc(args, capacity * 2 * sizeof(char *));
			if (!resized) {
				fprintf(stderr, _("Out of memory\n"));
				goto err;
			}
			memset(resized + capacity, 0,
			       capacity * sizeof(char *));
			capacity *= 2;
			args = resized;
			*cmd = resized;
		}
		if (asprintf(&args[index], "./%s", entry->d_name) == -1) {
			args[index] = NULL;
			goto err;
		}
		index++;
		errno = 0;
	}
	if (errno != 0) {
		fprintf(stderr, _("Failed to read %s: %m\n"), src);
		goto err;
	}
	strdup_or_err(args, index, dst);
	index++;
	args[index] = NULL;
	closedir(dir);
	return 0;
err:
	closedir(dir);
	if (args) {
		free_args(args);
		*cmd = NULL;
	}
	return -1;
}

/*
 * Recursively delete a directory.
 * SAFETY: This function will NOT follow symbolic links (AT_SYMLINK_NOFOLLOW).
 *         As a result, this function can be run safely on a directory owned by
 *         a non-root user: symbolic links to root paths (such as /root) will
 *         not be followed.
 */
#define RM_RF_MAXDEPTH 128
static bool rm_rf(int targetfd, const char *path, unsigned int depth,
		  bool removetop)
{
	struct stat statbuf;

	if (fstatat(targetfd, path, &statbuf, AT_SYMLINK_NOFOLLOW) < 0) {
		if (errno == ENOENT) {
			return true;
		}
		perror("fstatat");
		return false;
	}

	if (S_ISDIR(statbuf.st_mode)) {
		if (depth >= RM_RF_MAXDEPTH) {
			fprintf(stderr,
				_("rm_rf: directory tree too deep, giving up\n"));
			return false;
		}
		const int newfd =
			openat(targetfd, path,
			       O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (newfd < 0) {
			perror("openat");
			return false;
		}

		DIR *dir = fdopendir(newfd);
		if (!dir) {
			perror("fdopendir");
			close(newfd);
			return false;
		}

		struct dirent *entry;
		int rc = true;
		while ((entry = readdir(dir)) != NULL) {
			if (strcmp(entry->d_name, ".") == 0 ||
			    strcmp(entry->d_name, "..") == 0) {
				continue;
			}

			if (!rm_rf(dirfd(dir), entry->d_name, depth + 1,
				   true)) {
				rc = false;
			}
		}

		closedir(dir);

		if (removetop) {
			if (unlinkat(targetfd, path, AT_REMOVEDIR) < 0) {
				perror("unlinkat");
				rc = false;
			}
		}

		return rc;
	}

	if (removetop) {
		if (unlinkat(targetfd, path, 0) < 0) {
			perror("unlinkat");
			return false;
		}
	}

	return true;
}

/*
 * setfsuid() returns the previous fsuid value,
 * and does not reliably set errno on errors.
 * Let's do better.
 */
static int setfsuid_checked(uid_t old, uid_t new)
{
	int rc;

	rc = setfsuid(new);
	if ((uid_t)rc != old) {
		int save_errno = errno;
		fprintf(stderr,
			"setfsuid(%u): Returned unexpected old uid %u\n", new,
			(uid_t)rc);
		if (save_errno)
			errno = save_errno;
		else
			errno = EPERM;
		return -1;
	}

	rc = setfsuid(-1);
	if ((uid_t)rc != new) {
		int save_errno = errno;
		fprintf(stderr,
			"setfsuid(%u): Produced unexpected new uid %u\n", new,
			(uid_t)rc);
		if (save_errno)
			errno = save_errno;
		else
			errno = EPERM;
		return -1;
	}

	return 0;
}

/**
 * Clean up runtime temporary directory.  Returns 0 if no problem was detected,
 * >0 if some error was detected, but errors here are treated as non-fatal and
 * left to tmpwatch to finish incomplete cleanup.
 * If @copy_content is set, the content is first copied back to the
 * user-specified directory, which must be passed pinned as @src_fd.
 */
static int cleanup_tmpdir(const char *tmpdir, int src_fd, struct passwd *pwd,
			  int copy_content)
{
	char **args;
	int rc = 0;

	/* rsync files back */
	if (copy_content) {
		args = calloc(8, sizeof(char *));
		if (!args) {
			fprintf(stderr, _("Out of memory\n"));
			return 1;
		}

		strdup_or_err(args, 0, "/usr/bin/rsync");
		strdup_or_err(args, 1, "--exclude=.X11-unix");
		strdup_or_err(args, 2, "-utrlHDq");
		strdup_or_err(args, 3, "--delete");
		strdup_or_err(args, 4, "--");
		if (asprintf(&args[5], "%s/", tmpdir) == -1) {
			fprintf(stderr, _("Out of memory\n"));
			free_args(args);
			return 1;
		}
		strdup_or_err(args, 6, ".");
		args[7] = NULL;

		if (spawn_command(args, pwd->pw_uid, src_fd) != 0) {
			fprintf(stderr,
				_("Failed to copy files from the runtime temporary directory\n"));
			rc++;
		}
		free_args(args);
	}

	/* Remove files under the tmpdir as the user */
	if (setfsuid_checked(0, pwd->pw_uid) < 0) {
		fprintf(stderr,
			_("unable to switch to user for removing files under tmp dir\n"));
		return ++rc;
	}
	if (!rm_rf(AT_FDCWD, tmpdir, 0, false)) {
		fprintf(stderr,
			_("Failed to recursively remove directory %s\n"),
			tmpdir);
		rc++;
	}

	/* Then remove the tmpdir itself as root */
	if (setfsuid_checked(pwd->pw_uid, 0) < 0) {
		fprintf(stderr,
			_("unable to switch back to root to delete tmpdir\n"));
		return ++rc;
	}
	if (rmdir(tmpdir) < 0) {
		fprintf(stderr, _("Failed to remove directory %s: %m\n"),
			tmpdir);
		rc++;
	}

	return rc;
err:
	if (args)
		free_args(args);
	return 1;
}

/**
 * seunshare will create a tmpdir in /tmp, with root ownership.  The parent
 * process waits for it child to exit to attempt to remove the directory.  If
 * it fails to remove the directory, we will need to rely on tmpreaper/tmpwatch
 * to clean it up.
 */
static char *create_tmpdir(const char *src, int src_fd, struct stat *src_st,
			   struct stat *out_st, struct passwd *pwd,
			   const char *execcon)
{
	char *tmpdir = NULL;
	int fd_t = -1, fd_s = -1;
	struct stat tmp_st;
	char *con = NULL;
	bool created = false;
	/* u::rwx,u:<caller>:rwx,g::---,m::rwx,o::--- */
	const __le16 rwx = htole16(ACL_READ | ACL_WRITE | ACL_EXECUTE);
	const __le32 no_id = htole32(ACL_UNDEFINED_ID);
	const struct {
		struct posix_acl_xattr_header hdr;
		struct posix_acl_xattr_entry ent[5];
	} acl = {
		.hdr = { htole32(POSIX_ACL_XATTR_VERSION) },
		.ent = {
			{ htole16(ACL_USER_OBJ), rwx, no_id },
			{ htole16(ACL_USER), rwx, htole32(pwd->pw_uid) },
			{ htole16(ACL_GROUP_OBJ), htole16(0), no_id },
			{ htole16(ACL_MASK), rwx, no_id },
			{ htole16(ACL_OTHER), htole16(0), no_id },
		},
	};

	/* get selinux context of source directory */
	if (execcon) {
		if (setfsuid_checked(0, pwd->pw_uid))
			goto err;
		if ((fd_s = pin_dir(src, &tmp_st)) < 0)
			goto err;
		if (tmp_st.st_dev != src_st->st_dev ||
		    tmp_st.st_ino != src_st->st_ino) {
			fprintf(stderr,
				_("%s was replaced by a different directory\n"),
				src);
			goto err;
		}
		if (fgetfilecon(fd_s, &con) == -1) {
			fprintf(stderr,
				_("Failed to get context of the directory %s: %m\n"),
				src);
			goto err;
		}
		if (setfsuid_checked(pwd->pw_uid, 0) < 0)
			goto err;
	}

	if (asprintf(&tmpdir, "/tmp/.sandbox-%s-XXXXXX", pwd->pw_name) == -1) {
		fprintf(stderr, _("Out of memory\n"));
		tmpdir = NULL;
		goto err;
	}
	if (mkdtemp(tmpdir) == NULL) {
		fprintf(stderr, _("Failed to create temporary directory: %s\n"),
			strerror(errno));
		goto err;
	}

	created = true;

	/* temporary directory must be owned by root:user */
	fd_t = pin_dir(tmpdir, out_st);
	if (fd_t < 0)
		goto err;

	if (check_owner_uid(0, tmpdir, out_st) < 0)
		goto err;

	if (check_owner_gid(getgid(), tmpdir, out_st) < 0)
		goto err;

	/*
	 * Give the calling user access through an ACL entry for its UID
	 * rather than through the group, which may have other members who
	 * must not be able to read or populate the sandbox /tmp. Fail if
	 * /tmp does not support ACLs instead of falling back to the group.
	 */
	if (fsetxattr(fd_t, "system.posix_acl_access", &acl, sizeof(acl), 0) ==
	    -1) {
		fprintf(stderr, _("Unable to set ACL on %s: %s\n"), tmpdir,
			strerror(errno));
		goto err;
	}

	/*
	 * change permissions of the temporary directory; now that it has
	 * an ACL, the group bits are the ACL mask, not the group's access
	 */
	if (fchmod(fd_t, 01770) == -1) {
		fprintf(stderr, _("Unable to change mode on %s: %s\n"), tmpdir,
			strerror(errno));
		goto err;
	}
	/* re-stat again to pick change mode */
	if (fstat(fd_t, out_st) == -1) {
		fprintf(stderr, _("Failed to stat directory %s: %s\n"), tmpdir,
			strerror(errno));
		goto err;
	}

	/* copy selinux context */
	if (execcon) {
		if (fsetfilecon(fd_t, con) == -1) {
			fprintf(stderr,
				_("Failed to set context of the directory %s: %s\n"),
				tmpdir, strerror(errno));
			goto err;
		}
	}

	if (copy_in(src_fd, src, tmpdir, pwd->pw_uid) != 0) {
		fprintf(stderr,
			_("Failed to populate runtime temporary directory\n"));
		cleanup_tmpdir(tmpdir, -1, pwd, 0);
		created = false;
		goto err;
	}

	goto good;
err:
	if (created) {
		/*
		 * Best-effort removal of still-empty tmpdir.
		 * We do not use setfsuid_checked() here
		 * because the fsuid is indeterminate on
		 * some error paths.
		 */
		(void)setfsuid(0);
		(void)rmdir(tmpdir);
	}
	free(tmpdir);
	tmpdir = NULL;
good:
	if (fd_t >= 0)
		close(fd_t);
	if (fd_s >= 0)
		close(fd_s);
	freecon(con);
	con = NULL;
	return tmpdir;
}

int main(int argc, char **argv)
{
	int status = -1;
	const char *execcon = NULL;
	const char *pipewire_socket = NULL;
	const char *wayland_display = NULL;

	int clflag; /* holds codes for command line flags */
	int kill_all = 0;

	char *homedir_s = NULL; /* homedir spec'd by user in argv[] */
	char *tmpdir_s = NULL; /* tmpdir spec'd by user in argv[] */
	char *tmpdir_r = NULL; /* tmpdir created by seunshare */
	char *runuserdir_s =
		NULL; /* /var/run/user/UID spec'd by user in argv[] */

	struct stat st_homedir;
	struct stat st_tmpdir_s;
	struct stat st_tmpdir_r;
	struct stat st_runuserdir_s;

	int fd;
	int fd_tmpdir_s = -1;

	const struct option long_options[] = {
		{ "homedir", 1, NULL, 'h' },	  { "tmpdir", 1, NULL, 't' },
		{ "runuserdir", 1, NULL, 'r' },	  { "kill", 0, NULL, 'k' },
		{ "verbose", 0, NULL, 'v' },	  { "context", 1, NULL, 'Z' },
		{ "capabilities", 0, NULL, 'C' }, { "wayland", 1, NULL, 'W' },
		{ "pipewire", 1, NULL, 'P' },	  { NULL, 0, NULL, 0 }
	};

	uid_t uid = getuid();
	/*
	if (!uid) {
		fprintf(stderr, _("Must not be root"));
		return -1;
	}
*/

#ifdef USE_NLS
	setlocale(LC_ALL, "");
	bindtextdomain(PACKAGE, LOCALEDIR);
	textdomain(PACKAGE);
#endif

	struct passwd *pwd = getpwuid(uid);
	if (!pwd) {
		perror(_("getpwduid failed"));
		return -1;
	}

	if (!verify_shell(pwd->pw_shell)) {
		fprintf(stderr, _("Error: User shell is not valid\n"));
		return -1;
	}

	while (1) {
		clflag = getopt_long(argc, argv,
				     "Ckvh:r:t:W:P:Z:", long_options, NULL);
		if (clflag == -1)
			break;

		switch (clflag) {
		case 't':
			tmpdir_s = optarg;
			break;
		case 'k':
			kill_all = 1;
			break;
		case 'h':
			homedir_s = optarg;
			break;
		case 'r':
			runuserdir_s = optarg;
			break;
		case 'v':
			verbose++;
			break;
		case 'C':
			/*
			 * This is a no-op ever since
			 * commit 1f0b5bd920c8 switched
			 * the default to support
			 * use of file-cap binaries.
			 */
			cap_set = CAPNG_SELECT_CAPS;
			break;
		case 'P':
			pipewire_socket = optarg;
			break;
		case 'W':
			wayland_display = optarg;
			break;
		case 'Z':
			execcon = optarg;
			break;
		default:
			fprintf(stderr, "%s\n", USAGE_STRING);
			return -1;
		}
	}

	if ((wayland_display && (strchr(wayland_display, '/') ||
				 !strcmp(wayland_display, ".."))) ||
	    (pipewire_socket && (strchr(pipewire_socket, '/') ||
				 !strcmp(pipewire_socket, "..")))) {
		fprintf(stderr,
			_("Error: -W/-P must be a socket name, not a path\n"));
		return -1;
	}

	if (!homedir_s && !tmpdir_s) {
		fprintf(stderr,
			_("Error: tmpdir and/or homedir required\n %s\n"),
			USAGE_STRING);
		return -1;
	}

	if (argc - optind < 1) {
		fprintf(stderr, _("Error: executable required\n %s\n"),
			USAGE_STRING);
		return -1;
	}

	if (execcon && is_selinux_enabled() != 1) {
		fprintf(stderr,
			_("Error: execution context specified, but SELinux is not enabled\n"));
		return -1;
	}

	if (set_signal_handles())
		return -1;

	/* set fsuid to ruid */
	/* Changing fsuid is usually required when user-specified directory is
	 * on an NFS mount.  It's also desired to avoid leaking info about
	 * existence of the files not accessible to the user. */
	if (setfsuid_checked(0, uid) < 0) {
		fprintf(stderr, _("Error: unable to setfsuid\n"));
		return -1;
	}

	/*
	 * Perform early validation of the caller-provided directories so we
	 * can fail fast, but we unfortunately have to redo this after
	 * unsharing the mount namespace in the child so that it can use
	 * the descriptors for subsequent mount(2) calls. Otherwise,
	 * they end up with a different mount namespace and mount(2) fails
	 * with errno EINVAL.
	 */
	if (homedir_s) {
		fd = pin_dir(homedir_s, &st_homedir);
		if (fd < 0)
			return -1;
		if (check_owner_uid(uid, homedir_s, &st_homedir))
			return -1;
		close(fd);
	}
	if (tmpdir_s) {
		fd_tmpdir_s = pin_dir(tmpdir_s, &st_tmpdir_s);
		if (fd_tmpdir_s < 0)
			return -1;
		if (check_owner_uid(uid, tmpdir_s, &st_tmpdir_s))
			return -1;
	}
	if (runuserdir_s) {
		fd = pin_dir(runuserdir_s, &st_runuserdir_s);
		if (fd < 0)
			return -1;
		if (check_owner_uid(uid, runuserdir_s, &st_runuserdir_s))
			return -1;
		close(fd);
	}

	if (setfsuid_checked(uid, 0) < 0)
		return -1;

	/* create runtime tmpdir */
	if (tmpdir_s) {
		tmpdir_r = create_tmpdir(tmpdir_s, fd_tmpdir_s, &st_tmpdir_s,
					 &st_tmpdir_r, pwd, execcon);
		if (!tmpdir_r) {
			fprintf(stderr,
				_("Failed to create runtime temporary directory\n"));
			return -1;
		}
	}

	/* spawn child process */
	child = fork();
	if (child == -1) {
		perror(_("Unable to fork"));
		goto err;
	}

	if (child == 0) {
		char *display = NULL;
		char *LANG = NULL;
		char *RUNTIME_DIR = NULL;
		char *XDG_SESSION_TYPE = NULL;
		int rc = -1;
		char *resolved_path = NULL;
		int fd_homedir_s = -1, fd_curhomedir = -1;
		int fd_runuserdir_s = -1, fd_runtime_dir = -1;
		int fd_tmpdir_r = -1, fd_tmp = -1, fd_var_tmp = -1;
		struct stat sb;
		pid_t sandbox;

		/*
		 * Put the sandbox in its own PID namespace so that when its
		 * init (the sandboxed command) exits, the kernel SIGKILLs
		 * every remaining descendant regardless of process group,
		 * and does so before the parent's waitpid() can return.
		 *
		 * unshare(CLONE_NEWPID) affects subsequent children only,
		 * so fork once more; this intermediate process is what the
		 * parent waits on and just relays the sandbox exit status.
		 * Take a new session first so the parent's kill(-child, ...)
		 * addresses this process group, which the sandbox and its
		 * well-behaved descendants stay in.
		 */
		if (setsid() == (pid_t)-1) {
			perror(_("setsid"));
			exit(-1);
		}
		if (unshare(CLONE_NEWPID) < 0) {
			perror(_("Failed to create PID namespace"));
			exit(-1);
		}
		sandbox = fork();
		if (sandbox == -1) {
			perror(_("Unable to fork"));
			exit(-1);
		}
		if (sandbox > 0) {
			int st;

			/*
			 * Ignore forwarded signals so this process outlives
			 * the sandbox and the PID namespace guarantee holds;
			 * the process-group signal reaches the sandbox
			 * directly.
			 */
			signal(SIGINT, SIG_IGN);
			signal(SIGHUP, SIG_IGN);
			signal(SIGTERM, SIG_IGN);
			signal(SIGQUIT, SIG_IGN);

			if (waitpid(sandbox, &st, 0) < 0)
				exit(-1);
			status_to_retval(st, st);
			exit(st);
		}

		/* PID 1 in the new namespace from here on. */

		if (unshare(CLONE_NEWNS) < 0) {
			perror(_("Failed to unshare"));
			goto childerr;
		}

		/*
		 * Remount / as SLAVE so that nothing mounted in the namespace
		 * shows up in the parent. Going through SHARED first leaves
		 * the propagation from the parent as it is, but turns the
		 * unbindable mounts of this namespace into private ones: the
		 * recursive binds below would silently leave them out.
		 */
		if (mount("none", "/", NULL, MS_SHARED | MS_REC, NULL) < 0 ||
		    mount("none", "/", NULL, MS_SLAVE | MS_REC, NULL) < 0) {
			goto childerr;
		}

		/* assume fsuid==ruid after this point */
		if (setfsuid_checked(0, uid) < 0)
			goto childerr;

		/*
		 * Now we can pin the source directories in this namespace
		 * for later use by mount(2). We recheck that each
		 * directory is the same inode and still has the
		 * expected ownership as the early validation.
		 */
		if (homedir_s) {
			fd_homedir_s = pin_dir(homedir_s, &sb);
			if (fd_homedir_s < 0)
				goto childerr;
			if (sb.st_dev != st_homedir.st_dev ||
			    sb.st_ino != st_homedir.st_ino)
				goto childerr;
			if (check_owner_uid(uid, homedir_s, &sb))
				goto childerr;
		}
		/*
		 * NB We don't need to re-pin tmpdir_s, just tmpdir_r,
		 * since the child never uses tmpdir_s.
		 */
		if (tmpdir_r) {
			fd_tmpdir_r = pin_dir(tmpdir_r, &sb);
			if (fd_tmpdir_r < 0)
				goto childerr;
			/*
			 * tmpdir_r checks differ in that it is
			 * root-owned and we also want to validate
			 * that the mode is still correct.
			 */
			if (sb.st_dev != st_tmpdir_r.st_dev ||
			    sb.st_ino != st_tmpdir_r.st_ino ||
			    sb.st_mode != st_tmpdir_r.st_mode)
				goto childerr;
			if (check_owner_uid(0, tmpdir_r, &sb))
				goto childerr;
		}
		if (runuserdir_s) {
			fd_runuserdir_s = pin_dir(runuserdir_s, &sb);
			if (fd_runuserdir_s < 0)
				goto childerr;
			if (sb.st_dev != st_runuserdir_s.st_dev ||
			    sb.st_ino != st_runuserdir_s.st_ino)
				goto childerr;
			if (check_owner_uid(uid, runuserdir_s, &sb))
				goto childerr;
		}

		resolved_path = realpath(pwd->pw_dir, NULL);
		if (!resolved_path)
			goto childerr;

		fd_curhomedir = pin_dir(resolved_path, &sb);
		if (fd_curhomedir < 0)
			goto childerr;
		if (check_owner_uid(uid, resolved_path, &sb) < 0)
			goto childerr;

		if ((RUNTIME_DIR = getenv("XDG_RUNTIME_DIR")) != NULL) {
			if ((RUNTIME_DIR = strdup(RUNTIME_DIR)) == NULL) {
				perror(_("Out of memory"));
				goto childerr;
			}
		} else {
			if (asprintf(&RUNTIME_DIR, "/run/user/%d", uid) == -1) {
				perror(_("Out of memory\n"));
				goto childerr;
			}
		}

		if (runuserdir_s) {
			fd_runtime_dir = pin_dir(RUNTIME_DIR, &sb);
			if (fd_runtime_dir < 0)
				goto childerr;
			if (check_owner_uid(uid, RUNTIME_DIR, &sb) < 0)
				goto childerr;
		}

		/* Pin /var/tmp ahead of every mount, it may point into /tmp */
		if (tmpdir_s) {
			fd_var_tmp = pin_var_tmp();
			if (fd_var_tmp < 0)
				goto childerr;
		}

		if ((XDG_SESSION_TYPE = getenv("XDG_SESSION_TYPE")) != NULL) {
			if ((XDG_SESSION_TYPE = strdup(XDG_SESSION_TYPE)) ==
			    NULL) {
				perror(_("Out of memory"));
				goto childerr;
			}
		}

		if (runuserdir_s && (wayland_display || pipewire_socket)) {
			if (wayland_display &&
			    seunshare_mount_file(
				    uid, fd_runtime_dir, wayland_display,
				    fd_runuserdir_s, wayland_display) == -1)
				goto childerr;

			if (pipewire_socket &&
			    seunshare_mount_file(uid, fd_runtime_dir,
						 "pipewire-0", fd_runuserdir_s,
						 pipewire_socket) == -1)
				goto childerr;
		}

		/*
		 * mount homedir, runuserdir and tmpdir, in this order.
		 * The caller-supplied directories are bound recursively:
		 * a plain bind would leave out the mounts below them and
		 * expose what those mounts hide or make read-only.
		 */
		if (runuserdir_s &&
		    seunshare_mount(runuserdir_s, fd_runuserdir_s, RUNTIME_DIR,
				    fd_runtime_dir, MS_REC, 0) != 0)
			goto childerr;
		if (homedir_s &&
		    seunshare_mount(homedir_s, fd_homedir_s, resolved_path,
				    fd_curhomedir, MS_REC, 0) != 0)
			goto childerr;
		if (tmpdir_s) {
			fd_tmp = open("/tmp", O_RDONLY | O_DIRECTORY |
						      O_NOFOLLOW | O_CLOEXEC);
			if (fd_tmp < 0) {
				perror(_("Failed to open /tmp"));
				goto childerr;
			}

			if (seunshare_mount(
				    tmpdir_r, fd_tmpdir_r, "/tmp", fd_tmp, 0,
				    MS_NODEV | MS_NOSUID | MS_NOEXEC) < 0)
				goto childerr;

			/*
			 * Reopen /tmp to get the mount just made and bind
			 * that one: nodev, nosuid and noexec are inherited
			 * from it, whereas a remount would have to resolve
			 * the name /var/tmp once more.
			 */
			close(fd_tmp);
			fd_tmp = pin_dir("/tmp", NULL);
			if (fd_tmp < 0)
				goto childerr;

			if (seunshare_mount("/tmp", fd_tmp, "/var/tmp",
					    fd_var_tmp, 0, 0) < 0)
				goto childerr;
		}

		if (drop_privs(uid) != 0)
			goto childerr;

		/* construct a new environment */

		if (XDG_SESSION_TYPE &&
		    strcmp(XDG_SESSION_TYPE, "wayland") == 0) {
			if (wayland_display == NULL &&
			    (wayland_display = getenv("WAYLAND_DISPLAY")) !=
				    NULL) {
				if ((wayland_display =
					     strdup(wayland_display)) == NULL) {
					perror(_("Out of memory"));
					goto childerr;
				}
			}
		} else {
			if ((display = getenv("DISPLAY")) != NULL) {
				if ((display = strdup(display)) == NULL) {
					perror(_("Out of memory"));
					goto childerr;
				}
			}
		}

		/* construct a new environment */
		if ((LANG = getenv("LANG")) != NULL) {
			if ((LANG = strdup(LANG)) == NULL) {
				perror(_("Out of memory"));
				goto childerr;
			}
		}

		if ((rc = clearenv()) != 0) {
			perror(_("Failed to clear environment"));
			goto childerr;
		}
		if (display) {
			rc |= setenv("DISPLAY", display, 1);
		}
		if (wayland_display) {
			rc |= setenv("WAYLAND_DISPLAY", wayland_display, 1);
		}

		if (XDG_SESSION_TYPE)
			rc |= setenv("XDG_SESSION_TYPE", XDG_SESSION_TYPE, 1);

		if (LANG)
			rc |= setenv("LANG", LANG, 1);
		if (RUNTIME_DIR)
			rc |= setenv("XDG_RUNTIME_DIR", RUNTIME_DIR, 1);
		rc |= setenv("HOME", pwd->pw_dir, 1);
		rc |= setenv("SHELL", pwd->pw_shell, 1);
		rc |= setenv("USER", pwd->pw_name, 1);
		rc |= setenv("LOGNAME", pwd->pw_name, 1);
		rc |= setenv("PATH", DEFAULT_PATH, 1);
		if (rc != 0) {
			fprintf(stderr, _("Failed to construct environment\n"));
			goto childerr;
		}

		if (chdir(pwd->pw_dir)) {
			perror(_("Failed to change dir to homedir"));
			goto childerr;
		}

		/* selinux context */
		if (execcon) {
			/* try dyntransition, since no_new_privs can interfere
			 * with setexeccon */
			if (setcon(execcon) != 0) {
				/* failed; fall back to setexeccon */
				if (setexeccon(execcon) != 0) {
					fprintf(stderr,
						_("Could not set exec context to %s. %s\n"),
						execcon, strerror(errno));
					goto childerr;
				}
			}
		}

		execv(argv[optind], argv + optind);
		fprintf(stderr, _("Failed to execute command %s: %s\n"),
			argv[optind], strerror(errno));
childerr:
		if (fd_homedir_s >= 0)
			close(fd_homedir_s);
		if (fd_curhomedir >= 0)
			close(fd_curhomedir);
		if (fd_runuserdir_s >= 0)
			close(fd_runuserdir_s);
		if (fd_runtime_dir >= 0)
			close(fd_runtime_dir);
		if (fd_tmpdir_r >= 0)
			close(fd_tmpdir_r);
		if (fd_tmp >= 0)
			close(fd_tmp);
		if (fd_var_tmp >= 0)
			close(fd_var_tmp);
		free(resolved_path);
		free(display);
		free(LANG);
		free(RUNTIME_DIR);
		free(XDG_SESSION_TYPE);
		exit(-1);
	}

	if (drop_caps() == -1)
		goto err;

	status = wait_for_sandbox();

	if (execcon && kill_all)
		fprintf(stderr,
			"-k/--kill no longer supported; run killall -Z %s\n",
			execcon);

	if (tmpdir_r)
		cleanup_tmpdir(tmpdir_r, fd_tmpdir_s, pwd, 1);

err:
	if (fd_tmpdir_s >= 0)
		close(fd_tmpdir_s);
	free(tmpdir_r);
	return status;
}
