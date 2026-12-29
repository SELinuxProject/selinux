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
#include <sys/mman.h>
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
#define SANDBOX_STACK_SIZE (1024 * 1024)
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
static volatile sig_atomic_t ending = 0;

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
 * Pass an interrupt on to the process group of the sandbox, and end the
 * sandbox on the signals that are to end seunshare. The command need not end
 * on a signal, and the policy need not let seunshare signal its domain. The
 * init of the PID namespace is a process of seunshare, though, and SIGKILL
 * for it has the kernel kill all of the namespace.
 */
static void handler(int sig)
{
	int saved_errno = errno;
	pid_t pid = child;

	if (sig != SIGINT)
		ending = 1;
	if (pid > 0) {
		if (sig == SIGINT)
			kill(-pid, sig);
		else
			kill(pid, SIGKILL);
	}
	errno = saved_errno;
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

	/*
	 * End the sandbox on these, also when the caller ignores them, and
	 * stay to clean up after it.
	 */
	if (signal(SIGHUP, handler) == SIG_ERR ||
	    signal(SIGTERM, handler) == SIG_ERR ||
	    signal(SIGQUIT, handler) == SIG_ERR) {
		perror(_("Unable to set signal handlers"));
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

static int rsynccmd(const char *src, const char *dst, char ***cmd, char **list,
		    size_t *list_len);
static void free_args(char **args);

/*
 * Run cmd with the len bytes at input as its standard input. Returns the
 * exit status of cmd, and never 0 unless cmd was given all of the input.
 */
static int run_with_input(char **cmd, const char *input, size_t len)
{
	int fds[2];
	int pid;
	int status = -1;
	bool written = true;

	if (pipe(fds) < 0) {
		perror(_("Unable to create a pipe"));
		return -1;
	}

	pid = fork();
	if (pid == -1) {
		perror(_("Unable to fork"));
		return -1;
	}

	if (pid == 0) {
		close(fds[1]);
		if (fds[0] != STDIN_FILENO) {
			if (dup2(fds[0], STDIN_FILENO) < 0) {
				perror(_(
					"Unable to redirect the standard input"));
				exit(-1);
			}
			close(fds[0]);
		}

		if (verbose > 1)
			printf("spawn_command: %s\n", cmd[0]);

		status = execv(cmd[0], cmd);
		exit(status);
	}

	close(fds[0]);
	/* cmd may end before it has read everything */
	signal(SIGPIPE, SIG_IGN);
	while (len > 0) {
		ssize_t n = write(fds[1], input, len);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			written = false;
			break;
		}
		input += n;
		len -= n;
	}
	close(fds[1]);

	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR) {
			status = -1;
			break;
		}
	}
	status_to_retval(status, status);
	if (!written && status == 0)
		status = -1;
	return status;
}

/*
 * Copy what is in the directory src_fd, which is src, to dst with rsync.
 *
 * The directory is read by a process that has dropped all privileges and
 * is in that directory, and that gives the names to rsync. With
 * CAP_SYS_PTRACE, a directory like /proc/PID/map_files lists for seunshare
 * what it does not list for the caller, who can see what rsync is given.
 */
static int copy_in(int src_fd, const char *src, const char *dst, uid_t uid)
{
	char **cmd = NULL;
	char *list = NULL;
	size_t list_len = 0;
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

		if (rsynccmd(src, dst, &cmd, &list, &list_len) < 0)
			exit(-1);

		status = run_with_input(cmd, list, list_len);
		free_args(cmd);
		free(list);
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

/*
 * Build the rsync command that copies what is in the current directory,
 * which is src, to dst, and the list of what that is, for the standard
 * input of the command: a directory can hold more names than a command
 * can have arguments. The names are relative to the current directory:
 * rsync is to copy from the directory that was checked, and not from what
 * the name of that directory leads to by the time rsync looks it up.
 */
static int rsynccmd(const char *src, const char *dst, char ***cmd, char **list,
		    size_t *list_len)
{
	char **args = NULL;
	struct dirent *entry;
	DIR *dir;
	FILE *names;

	*cmd = NULL;
	*list = NULL;
	*list_len = 0;

	dir = opendir(".");
	if (!dir) {
		fprintf(stderr, _("Failed to open %s: %m\n"), src);
		return -1;
	}

	names = open_memstream(list, list_len);
	if (!names) {
		fprintf(stderr, _("Out of memory\n"));
		closedir(dir);
		return -1;
	}

	/* rsync -trlHDq --from0 --files-from=- -- . dst NULL */
	args = calloc(8, sizeof(char *));
	if (!args) {
		fprintf(stderr, _("Out of memory\n"));
		goto err;
	}

	strdup_or_err(args, 0, "/usr/bin/rsync");
	strdup_or_err(args, 1, "-trlHDq");
	strdup_or_err(args, 2, "--from0");
	strdup_or_err(args, 3, "--files-from=-");
	strdup_or_err(args, 4, "--");
	strdup_or_err(args, 5, ".");
	strdup_or_err(args, 6, dst);

	/*
	 * One checked pass: readdir() returns NULL both at the end of the
	 * directory and on a read error.  An error must abort, or rsync
	 * runs on a truncated list and the copy back with --delete later
	 * removes from the original directory what the list missed.
	 */
	errno = 0;
	while ((entry = readdir(dir)) != NULL) {
		if (strcmp(entry->d_name, ".") == 0 ||
		    strcmp(entry->d_name, "..") == 0) {
			errno = 0;
			continue;
		}
		/*
		 * With the slash, rsync does not take a name that starts
		 * with '#' or ';' for a comment. The name stays relative to
		 * the directory, and unlike with "./", rsync does not give
		 * dst the times of the directory.
		 */
		if (fprintf(names, "/%s", entry->d_name) < 0 ||
		    fputc('\0', names) == EOF) {
			fprintf(stderr, _("Out of memory\n"));
			goto err;
		}
		errno = 0;
	}
	if (errno != 0) {
		fprintf(stderr, _("Failed to read %s: %m\n"), src);
		goto err;
	}
	closedir(dir);
	if (fclose(names) != 0) {
		fprintf(stderr, _("Out of memory\n"));
		free_args(args);
		free(*list);
		*list = NULL;
		return -1;
	}
	*cmd = args;
	return 0;
err:
	closedir(dir);
	fclose(names);
	free(*list);
	*list = NULL;
	if (args)
		free_args(args);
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
 * Give the calling user @perm on the directory @fd through an ACL entry for
 * its UID rather than through the group, which may have other members who
 * must not be able to read or populate the sandbox /tmp. The owner keeps
 * all access, the group and others get none. Fails if the file system does
 * not support ACLs instead of falling back to the group.
 */
static int set_user_acl(int fd, uid_t uid, unsigned int perm)
{
	/* u::rwx,u:<caller>:<perm>,g::---,m::<perm>,o::--- */
	const __le16 rwx = htole16(ACL_READ | ACL_WRITE | ACL_EXECUTE);
	const __le32 no_id = htole32(ACL_UNDEFINED_ID);
	const struct {
		struct posix_acl_xattr_header hdr;
		struct posix_acl_xattr_entry ent[5];
	} acl = {
		.hdr = { htole32(POSIX_ACL_XATTR_VERSION) },
		.ent = {
			{ htole16(ACL_USER_OBJ), rwx, no_id },
			{ htole16(ACL_USER), htole16(perm), htole32(uid) },
			{ htole16(ACL_GROUP_OBJ), htole16(0), no_id },
			{ htole16(ACL_MASK), htole16(perm), no_id },
			{ htole16(ACL_OTHER), htole16(0), no_id },
		},
	};

	return fsetxattr(fd, "system.posix_acl_access", &acl, sizeof(acl), 0);
}

/* The name of the runtime temporary directory in its parent directory. */
#define TMPDIR_NAME "tmp"

/**
 * Clean up runtime temporary directory.  Returns 0 if no problem was detected,
 * >0 if some error was detected, but errors here are treated as non-fatal and
 * left to tmpwatch to finish incomplete cleanup.
 * If @copy_content is set, the content is first copied back to the
 * user-specified directory, which must be passed pinned as @src_fd.
 * @parent_fd is the pinned parent directory of @tmpdir: what is removed is
 * removed in it, whatever its name in /tmp refers to by now.
 */
static int cleanup_tmpdir(const char *tmpdir, int parent_fd, int src_fd,
			  struct passwd *pwd, int copy_content)
{
	char **args;
	char *parent;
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
	if (!rm_rf(parent_fd, TMPDIR_NAME, 0, false)) {
		fprintf(stderr,
			_("Failed to recursively remove directory %s\n"),
			tmpdir);
		rc++;
	}

	/* Then remove the tmpdir itself and its parent as root */
	if (setfsuid_checked(pwd->pw_uid, 0) < 0) {
		fprintf(stderr,
			_("unable to switch back to root to delete tmpdir\n"));
		return ++rc;
	}
	if (unlinkat(parent_fd, TMPDIR_NAME, AT_REMOVEDIR) < 0) {
		fprintf(stderr, _("Failed to remove directory %s: %m\n"),
			tmpdir);
		rc++;
	}
	parent = strndup(tmpdir, strlen(tmpdir) - strlen("/" TMPDIR_NAME));
	if (!parent) {
		fprintf(stderr, _("Out of memory\n"));
		return ++rc;
	}
	if (rmdir(parent) < 0) {
		fprintf(stderr, _("Failed to remove directory %s: %m\n"),
			parent);
		rc++;
	}
	free(parent);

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
 *
 * The tmpdir is mounted in the sandbox and has the context of the sandbox.
 * Root ownership keeps the application from changing its mode, unless root
 * is the caller.  The tmpdir is therefore not put in /tmp itself, but in a
 * directory of its own there, which is neither mounted in the sandbox nor
 * given its context, and which only root and the caller can search: the mode
 * of the tmpdir then does not decide who reaches it.  That directory is
 * returned pinned as @parent_fd, for cleanup_tmpdir().
 */
static char *create_tmpdir(const char *src, int src_fd, struct stat *src_st,
			   struct stat *out_st, int *parent_fd,
			   struct passwd *pwd, const char *execcon)
{
	char *parent = NULL, *tmpdir = NULL;
	int fd_p = -1, fd_t = -1, fd_s = -1;
	struct stat tmp_st;
	char *con = NULL;
	bool created_parent = false, created = false;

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

	/*
	 * The directory is named after the UID of the caller.  Its name is
	 * not used: it comes from the name service and need not be a single
	 * path component.
	 */
	if (asprintf(&parent, "/tmp/.sandbox-%u-XXXXXX",
		     (unsigned int)pwd->pw_uid) == -1) {
		fprintf(stderr, _("Out of memory\n"));
		parent = NULL;
		goto err;
	}
	if (mkdtemp(parent) == NULL) {
		fprintf(stderr, _("Failed to create temporary directory: %s\n"),
			strerror(errno));
		goto err;
	}

	created_parent = true;

	if (asprintf(&tmpdir, "%s/" TMPDIR_NAME, parent) == -1) {
		fprintf(stderr, _("Out of memory\n"));
		tmpdir = NULL;
		goto err;
	}

	/* both directories must be owned by root:user */
	fd_p = pin_dir(parent, &tmp_st);
	if (fd_p < 0)
		goto err;

	if (check_owner_uid(0, parent, &tmp_st) < 0)
		goto err;

	if (check_owner_gid(getgid(), parent, &tmp_st) < 0)
		goto err;

	/*
	 * The calling user only gets through the parent directory: what it
	 * holds is created and removed by root. With the ACL, the mode is
	 * 0710, and the group bits are the ACL mask, not the group's access.
	 */
	if (set_user_acl(fd_p, pwd->pw_uid, ACL_EXECUTE) == -1) {
		fprintf(stderr, _("Unable to set ACL on %s: %s\n"), parent,
			strerror(errno));
		goto err;
	}

	if (mkdirat(fd_p, TMPDIR_NAME, 0700) == -1) {
		fprintf(stderr, _("Failed to create temporary directory: %s\n"),
			strerror(errno));
		goto err;
	}

	created = true;

	fd_t = openat(fd_p, TMPDIR_NAME,
		      O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd_t < 0 || fstat(fd_t, out_st) == -1) {
		fprintf(stderr, _("Failed to open %s: %m\n"), tmpdir);
		goto err;
	}

	if (check_owner_uid(0, tmpdir, out_st) < 0)
		goto err;

	if (check_owner_gid(getgid(), tmpdir, out_st) < 0)
		goto err;

	if (set_user_acl(fd_t, pwd->pw_uid,
			 ACL_READ | ACL_WRITE | ACL_EXECUTE) == -1) {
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
		cleanup_tmpdir(tmpdir, fd_p, -1, pwd, 0);
		created_parent = false;
		goto err;
	}

	*parent_fd = fd_p;
	fd_p = -1;
	goto good;
err:
	if (created_parent) {
		/*
		 * Best-effort removal of the still-empty directories.
		 * We do not use setfsuid_checked() here
		 * because the fsuid is indeterminate on
		 * some error paths.
		 */
		(void)setfsuid(0);
		if (created)
			(void)unlinkat(fd_p, TMPDIR_NAME, AT_REMOVEDIR);
		(void)rmdir(parent);
	}
	free(tmpdir);
	tmpdir = NULL;
good:
	free(parent);
	if (fd_p >= 0)
		close(fd_p);
	if (fd_t >= 0)
		close(fd_t);
	if (fd_s >= 0)
		close(fd_s);
	freecon(con);
	con = NULL;
	return tmpdir;
}

/**
 * As the init of the PID namespace, wait until the command is gone and
 * return its exit status. The exit of this process then has the kernel kill
 * what the command has left behind.
 *
 * Only the exit of the command ends the wait. Any thread of the command can
 * make this process its tracer with PTRACE_TRACEME: waitpid() then also
 * returns for the stops of that thread, and the exit of the command is not
 * reported until the thread has been reaped, so wait for any child.
 */
static int wait_for_command(pid_t cmd)
{
	pid_t pid;
	int status;

	for (;;) {
		/* this reaps the orphans of the namespace as well */
		pid = waitpid(-1, &status, __WALL);
		if (pid < 0 && errno == EINTR)
			continue;
		if (pid < 0)
			return -1;
		/*
		 * Nobody would resume a stopped tracee, so end the sandbox
		 * as a SIGKILL would.
		 */
		if (WIFSTOPPED(status))
			return 128 + SIGKILL;
		if (pid == cmd)
			break;
	}
	status_to_retval(status, status);
	return status;
}

/* How the caller's /proc is mounted. */
struct proc_mount {
	int id;
	bool whole; /* a procfs from its root on */
	unsigned long flags;
	char options[128];
};

/* One line of /proc/self/mountinfo, see proc_pid_mountinfo(5). */
struct mount_line {
	int id;
	int parent;
	char *root;
	char *point;
	char *options;
	char *fstype;
	char *super_options;
};

/* Split the line, which is changed, into its fields. */
static int parse_mount_line(char *line, struct mount_line *m)
{
	char *field[6], *p = line, *s, *d;
	int i;

	line[strcspn(line, "\n")] = '\0';
	for (i = 0; i < 6; i++) {
		field[i] = strsep(&p, " ");
		if (!field[i])
			return -1;
	}
	/* a varying number of optional fields ends with a hyphen */
	do {
		s = strsep(&p, " ");
		if (!s)
			return -1;
	} while (strcmp(s, "-") != 0);
	m->fstype = strsep(&p, " ");
	if (!m->fstype || !strsep(&p, " ") || !p)
		return -1;
	m->super_options = p;

	m->id = atoi(field[0]);
	m->parent = atoi(field[1]);
	m->root = field[3];
	m->point = field[4];
	m->options = field[5];

	/* the kernel writes a space and the like in a name as \ooo */
	for (s = d = m->point; *s; s++, d++) {
		if (s[0] == '\\' && s[1] >= '0' && s[1] <= '3' && s[2] >= '0' &&
		    s[2] <= '7' && s[3] >= '0' && s[3] <= '7') {
			*d = (char)(((s[1] - '0') << 6) | ((s[2] - '0') << 3) |
				    (s[3] - '0'));
			s += 3;
		} else {
			*d = *s;
		}
	}
	*d = '\0';
	return 0;
}

/*
 * Find the option in a list that commas separate, and return its length. A
 * name that ends with = is the start of the option, any other name is all
 * of it.
 */
static size_t find_option(const char *list, const char *name,
			  const char **option)
{
	size_t len = strlen(name), n;

	while (*list) {
		n = strcspn(list, ",");
		if (strncmp(list, name, len) == 0 &&
		    (n == len || (len && name[len - 1] == '='))) {
			*option = list;
			return n;
		}
		list += n;
		if (*list == ',')
			list++;
	}
	return 0;
}

/* Return the ID of the mount that the name leads to, -1 if it is not known. */
static int mount_id(const char *name)
{
	char fdinfo[64], *line = NULL;
	size_t size = 0;
	int fd, id = -1;
	FILE *f;

	fd = open(name, O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	snprintf(fdinfo, sizeof(fdinfo), "/proc/self/fdinfo/%d", fd);
	f = fopen(fdinfo, "re");
	if (f) {
		while (getline(&line, &size, f) > 0) {
			if (sscanf(line, "mnt_id: %d", &id) == 1)
				break;
		}
		free(line);
		fclose(f);
	}
	close(fd);
	return id;
}

/* Find out how the /proc of this mount namespace is mounted. */
static int look_at_proc(struct proc_mount *pm)
{
	static const char *const kept[] = { "hidepid=", "gid=", "subset=" };
	struct mount_line m;
	char *line = NULL;
	const char *option;
	size_t size = 0, len, used, i;
	int rc = -1;
	FILE *f;

	pm->id = mount_id("/proc");
	if (pm->id < 0)
		return -1;
	f = fopen("/proc/self/mountinfo", "re");
	if (!f)
		return -1;
	while (getline(&line, &size, f) > 0) {
		if (parse_mount_line(line, &m) < 0)
			break;
		if (m.id != pm->id)
			continue;

		pm->whole = strcmp(m.fstype, "proc") == 0 &&
			    strcmp(m.root, "/") == 0 &&
			    strcmp(m.point, "/proc") == 0;
		pm->flags = MS_NOSUID | MS_NODEV | MS_NOEXEC;
		if (find_option(m.options, "ro", &option) ||
		    find_option(m.super_options, "ro", &option))
			pm->flags |= MS_RDONLY;
		/* in a user namespace, the kernel wants these kept as well */
		if (find_option(m.options, "noatime", &option))
			pm->flags |= MS_NOATIME;
		else if (find_option(m.options, "relatime", &option))
			pm->flags |= MS_RELATIME;
		else
			pm->flags |= MS_STRICTATIME;
		if (find_option(m.options, "nodiratime", &option))
			pm->flags |= MS_NODIRATIME;
		used = 0;
		pm->options[0] = '\0';
		rc = 0;
		for (i = 0; i < sizeof(kept) / sizeof(kept[0]); i++) {
			len = find_option(m.super_options, kept[i], &option);
			if (!len)
				continue;
			if (used + len + 2 > sizeof(pm->options)) {
				rc = -1;
				break;
			}
			if (used)
				pm->options[used++] = ',';
			memcpy(pm->options + used, option, len);
			used += len;
			pm->options[used] = '\0';
		}
		break;
	}
	free(line);
	fclose(f);
	return rc;
}

/* Is the name that of a directory with nothing in it? One that cannot be
 * opened or read to its end is not known to be. */
static bool is_empty_dir(const char *name)
{
	struct dirent *entry;
	bool empty = true;
	DIR *dir;
	int fd;

	fd = open(name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return false;
	dir = fdopendir(fd);
	if (!dir) {
		close(fd);
		return false;
	}
	while (empty) {
		/* the end of the directory or an error, which is not one */
		errno = 0;
		entry = readdir(dir);
		if (!entry) {
			empty = errno == 0;
			break;
		}
		empty = strcmp(entry->d_name, ".") == 0 ||
			strcmp(entry->d_name, "..") == 0;
	}
	closedir(dir);
	return empty;
}

/*
 * A procfs has just been mounted on the mount with this ID. Does it show
 * anything that a mount of the caller on a name in /proc had covered? A
 * mount on an empty directory has covered nothing, as for the kernel when
 * a user namespace mounts a procfs.
 */
static int uncovers(int id)
{
	struct mount_line m;
	char *line = NULL;
	size_t size = 0;
	int rc = 0;
	FILE *f;

	f = fopen("/proc/self/mountinfo", "re");
	if (!f)
		return -1;
	while (rc == 0 && getline(&line, &size, f) > 0) {
		if (parse_mount_line(line, &m) < 0)
			rc = -1;
		else if (m.parent == id && strcmp(m.point, "/proc") != 0 &&
			 !is_empty_dir(m.point))
			rc = 1;
	}
	/* Nothing is uncovered only if every mount was looked at: getline()
	 * can fail without an error of the stream, as when it has no memory
	 * for the line. */
	if (ferror(f) || (rc == 0 && !feof(f)))
		rc = -1;
	free(line);
	fclose(f);
	return rc;
}

/*
 * Give the sandbox a /proc of its PID namespace. With the one of the caller,
 * /proc/PID is not the process which getpid() and kill() have that number
 * for, and ps, pgrep and pkill work on the processes outside of the sandbox.
 *
 * The new mount is read-only if the one that it covers is, and has its
 * access time, hidepid, gid and subset options. The /proc of the caller stays where
 * - the mount is refused: a policy may not allow it for the domain of
 *   seunshare, and the kernel does not allow it in a user namespace whose
 *   /proc is covered in part, as in many containers;
 * - the caller has something mounted in /proc that the new mount would
 *   uncover, as a file over /proc/kcore or a read-only /proc/sys.
 * Only a new /proc that shows too much and cannot be taken away is an error.
 */
static int mount_proc(void)
{
	struct proc_mount caller;
	const char *reason;

	if (look_at_proc(&caller) < 0) {
		reason = _("cannot tell how it is mounted");
		goto keep;
	}
	if (!caller.whole) {
		reason = _("it is not a whole procfs");
		goto keep;
	}
	if (mount("proc", "/proc", "proc", caller.flags,
		  caller.options[0] ? caller.options : NULL) < 0) {
		reason = strerror(errno);
		goto keep;
	}
	if (uncovers(caller.id) == 0)
		return 0;
	if (umount2("/proc", MNT_DETACH) < 0) {
		perror(_("Failed to unmount the /proc of the sandbox"));
		return -1;
	}
	reason = _("a mount in it would be uncovered");
keep:
	if (verbose)
		fprintf(stderr, _("Keeping the /proc of the caller: %s\n"),
			reason);
	return 0;
}

/* What the sandbox takes over from main(). */
struct sandbox_args {
	uid_t uid;
	const struct passwd *pwd;
	const char *homedir_s;
	const char *tmpdir_s;
	const char *tmpdir_r;
	const char *runuserdir_s;
	const struct stat *st_homedir;
	const struct stat *st_tmpdir_r;
	const struct stat *st_runuserdir_s;
	int fd_tmpdir_p;
	const char *wayland_display;
	const char *pipewire_socket;
	const char *execcon;
	char **cmd;
};

/**
 * Set up the sandbox, run the command in it and stay as the init of the PID
 * namespace until the command is gone. This is the start function of clone()
 * and does not return.
 *
 * The command is not the init itself: an init is spared the signals which it
 * does not handle, has to reap the orphans of its namespace, and can only be
 * ended by a signal that the policy allows seunshare for its domain.
 */
static int sandbox_init(void *arg)
{
	const struct sandbox_args *args = arg;
	uid_t uid = args->uid;
	const struct passwd *pwd = args->pwd;
	const char *homedir_s = args->homedir_s;
	const char *tmpdir_s = args->tmpdir_s;
	const char *tmpdir_r = args->tmpdir_r;
	const char *runuserdir_s = args->runuserdir_s;
	const struct stat *st_homedir = args->st_homedir;
	const struct stat *st_tmpdir_r = args->st_tmpdir_r;
	const struct stat *st_runuserdir_s = args->st_runuserdir_s;
	const char *wayland_display = args->wayland_display;
	const char *pipewire_socket = args->pipewire_socket;
	const char *execcon = args->execcon;
	char **cmd = args->cmd;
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
	pid_t cmd_pid = -1;

	/*
	 * The parent of tmpdir_r is for the cleanup, which is not done here.
	 * Do not hold it open in a process that the command may be able to
	 * look at.
	 */
	if (args->fd_tmpdir_p >= 0)
		close(args->fd_tmpdir_p);

	/*
	 * PID 1 of the new namespace. The handlers of seunshare are not for
	 * this process nor for the command. It handles no signal, so that
	 * nothing in the namespace can end it.
	 */
	signal(SIGINT, SIG_DFL);
	signal(SIGTERM, SIG_DFL);
	signal(SIGQUIT, SIG_DFL);
	signal(SIGHUP, SIG_DFL);

	/*
	 * Take a new session, so that the terminal signals seunshare alone
	 * and its kill(-child, ...) addresses this process group, which the
	 * command and its well-behaved descendants stay in.
	 */
	if (setsid() == (pid_t)-1) {
		perror(_("setsid"));
		goto childerr;
	}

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

	if (mount_proc() < 0)
		goto childerr;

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
		if (sb.st_dev != st_homedir->st_dev ||
		    sb.st_ino != st_homedir->st_ino)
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
		if (sb.st_dev != st_tmpdir_r->st_dev ||
		    sb.st_ino != st_tmpdir_r->st_ino ||
		    sb.st_mode != st_tmpdir_r->st_mode)
			goto childerr;
		if (check_owner_uid(0, tmpdir_r, &sb))
			goto childerr;
	}
	if (runuserdir_s) {
		fd_runuserdir_s = pin_dir(runuserdir_s, &sb);
		if (fd_runuserdir_s < 0)
			goto childerr;
		if (sb.st_dev != st_runuserdir_s->st_dev ||
		    sb.st_ino != st_runuserdir_s->st_ino)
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
		if ((XDG_SESSION_TYPE = strdup(XDG_SESSION_TYPE)) == NULL) {
			perror(_("Out of memory"));
			goto childerr;
		}
	}

	if (runuserdir_s && (wayland_display || pipewire_socket)) {
		if (wayland_display &&
		    seunshare_mount_file(uid, fd_runtime_dir, wayland_display,
					 fd_runuserdir_s,
					 wayland_display) == -1)
			goto childerr;

		if (pipewire_socket &&
		    seunshare_mount_file(uid, fd_runtime_dir, "pipewire-0",
					 fd_runuserdir_s,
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
	if (homedir_s && seunshare_mount(homedir_s, fd_homedir_s, resolved_path,
					 fd_curhomedir, MS_REC, 0) != 0)
		goto childerr;
	if (tmpdir_s) {
		fd_tmp = open("/tmp",
			      O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (fd_tmp < 0) {
			perror(_("Failed to open /tmp"));
			goto childerr;
		}

		if (seunshare_mount(tmpdir_r, fd_tmpdir_r, "/tmp", fd_tmp, 0,
				    MS_NODEV | MS_NOSUID | MS_NOEXEC) < 0)
			goto childerr;

		/*
		 * Reopen /tmp to get the mount just made and bind that one:
		 * nodev, nosuid and noexec are inherited from it, whereas a
		 * remount would have to resolve the name /var/tmp once more.
		 */
		close(fd_tmp);
		fd_tmp = pin_dir("/tmp", NULL);
		if (fd_tmp < 0)
			goto childerr;

		if (seunshare_mount("/tmp", fd_tmp, "/var/tmp", fd_var_tmp, 0,
				    0) < 0)
			goto childerr;
	}

	if (drop_privs(uid) != 0)
		goto childerr;

	/* construct a new environment */

	if (XDG_SESSION_TYPE && strcmp(XDG_SESSION_TYPE, "wayland") == 0) {
		if (wayland_display == NULL &&
		    (wayland_display = getenv("WAYLAND_DISPLAY")) != NULL) {
			if ((wayland_display = strdup(wayland_display)) ==
			    NULL) {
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

	/*
	 * Only the command takes the context of the sandbox. This process
	 * keeps that of seunshare, which may therefore signal it whatever
	 * the policy says about the domain of the sandbox.
	 */
	fflush(NULL);
	cmd_pid = fork();
	if (cmd_pid == -1) {
		perror(_("Unable to fork"));
		goto childerr;
	}

	if (cmd_pid == 0) {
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

		execv(cmd[0], cmd);
		fprintf(stderr, _("Failed to execute command %s: %s\n"), cmd[0],
			strerror(errno));
	}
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
	if (cmd_pid > 0)
		exit(wait_for_command(cmd_pid));
	exit(-1);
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
	int fd_tmpdir_p = -1; /* parent directory of tmpdir_r */
	struct sandbox_args args;
	char *stack;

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
					 &st_tmpdir_r, &fd_tmpdir_p, pwd,
					 execcon);
		if (!tmpdir_r) {
			fprintf(stderr,
				_("Failed to create runtime temporary directory\n"));
			return -1;
		}
	}

	args.uid = uid;
	args.pwd = pwd;
	args.homedir_s = homedir_s;
	args.tmpdir_s = tmpdir_s;
	args.tmpdir_r = tmpdir_r;
	args.runuserdir_s = runuserdir_s;
	args.st_homedir = &st_homedir;
	args.st_tmpdir_r = &st_tmpdir_r;
	args.st_runuserdir_s = &st_runuserdir_s;
	args.fd_tmpdir_p = fd_tmpdir_p;
	args.wayland_display = wayland_display;
	args.pipewire_socket = pipewire_socket;
	args.execcon = execcon;
	args.cmd = argv + optind;

	/*
	 * Start the sandbox in a PID namespace of its own. Its init waits
	 * for the command and exits with its status. The kernel then
	 * SIGKILLs every other process of the namespace regardless of
	 * process group, and does so before the exit is reported here.
	 */
	stack = mmap(NULL, 2 * SANDBOX_STACK_SIZE, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
	if (stack == MAP_FAILED) {
		perror(_("Unable to allocate the stack of the sandbox"));
		goto err;
	}
	/* The middle is right for either direction of stack growth. */
	child = clone(sandbox_init, stack + SANDBOX_STACK_SIZE,
		      CLONE_NEWPID | SIGCHLD, &args);
	if (child == -1) {
		perror(_("Failed to create PID namespace"));
		munmap(stack, 2 * SANDBOX_STACK_SIZE);
		goto err;
	}
	/* The sandbox runs on a copy of it. */
	munmap(stack, 2 * SANDBOX_STACK_SIZE);

	/* A signal that came before child was set found nothing to end. */
	if (ending)
		kill(child, SIGKILL);

	if (drop_caps() == -1) {
		/*
		 * The sandbox is running, and the caller is told that it
		 * failed: do not leave it behind. With its init the kernel
		 * kills everything in the namespace. If it cannot be ended,
		 * still do not return before it is gone.
		 */
		if (kill(child, SIGKILL) < 0)
			perror(_("Failed to end the sandbox"));
		(void)wait_for_sandbox();
		goto err;
	}

	status = wait_for_sandbox();

	if (execcon && kill_all)
		fprintf(stderr,
			"-k/--kill no longer supported; run killall -Z %s\n",
			execcon);

	if (tmpdir_r)
		cleanup_tmpdir(tmpdir_r, fd_tmpdir_p, fd_tmpdir_s, pwd, 1);
	goto out;

err:
	/* No command has run to its end: there is nothing to copy back. */
	if (tmpdir_r)
		cleanup_tmpdir(tmpdir_r, fd_tmpdir_p, fd_tmpdir_s, pwd, 0);
out:
	if (fd_tmpdir_p >= 0)
		close(fd_tmpdir_p);
	if (fd_tmpdir_s >= 0)
		close(fd_tmpdir_s);
	free(tmpdir_r);
	return status;
}
