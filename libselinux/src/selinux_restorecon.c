/*
 * The majority of this code is from Android's
 * external/libselinux/src/android.c and upstream
 * selinux/policycoreutils/setfiles/restore.c
 *
 * See selinux_restorecon(3) for details.
 */

#include <unistd.h>
#include <string.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <fts.h>
#include <dirent.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/vfs.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <sys/syscall.h>
#include <linux/magic.h>
#ifdef __NR_openat2
#include <linux/openat2.h>
#endif
#include <libgen.h>
#include <syslog.h>
#include <assert.h>

#include <selinux/selinux.h>
#include <selinux/context.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>

#include "callbacks.h"
#include "selinux_internal.h"
#include "label_file.h"
#include "sha1.h"

static struct selabel_handle *fc_sehandle = NULL;
static bool selabel_no_digest;
static char *rootpath = NULL;
static size_t rootpathlen;

/* Information on excluded fs and directories. */
struct edir {
	char *directory;
	size_t size;
	/* True if excluded by selinux_restorecon_set_exclude_list(3). */
	bool caller_excluded;
};
#define CALLER_EXCLUDED true
static bool ignore_mounts;
static uint64_t exclude_non_seclabel_mounts(void);
static int exclude_count = 0;
static struct edir *exclude_lst = NULL;
/* /proc/mounts, kept open to see when the mount table changes */
static FILE *mounts_fp;
/* Calls that use the exclude list: it is brought up to date for the first */
static unsigned int exclude_users;
static pthread_mutex_t exclude_mutex = PTHREAD_MUTEX_INITIALIZER;
static uint64_t fc_count = 0; /* Number of files processed so far */
static uint64_t efile_count; /* Estimated total number of files */
static uint64_t progress_total; /* Total used for the progress percentage */
static pthread_mutex_t progress_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Store information on directories with xattr's. */
static struct dir_xattr *dir_xattr_list;
static struct dir_xattr *dir_xattr_last;

/* Number of errors ignored during the file tree walk. */
static long unsigned skipped_errors;

/* Number of successfully relabeled files or files that would be relabeled */
static long unsigned relabeled_files;

/* restorecon_flags for passing to restorecon_sb() */
struct rest_flags {
	bool nochange;
	bool verbose;
	bool progress;
	bool mass_relabel;
	bool set_specctx;
	bool set_user_role;
	bool add_assoc;
	bool recurse;
	bool userealpath;
	bool set_xdev;
	bool abort_on_error;
	bool syslog_changes;
	bool log_matches;
	bool ignore_noent;
	bool warnonnomatch;
	bool conflicterror;
	bool count_errors;
	bool count_relabeled;
	bool skip_multilink;
	bool have_proc;
};

/*
 * Whether /proc/self/fd names the files that this process has open. A procfs
 * alone does not say so: the one of a PID namespace that the caller is not
 * in, as in the mount namespace of a container that was entered by itself,
 * has no /proc/self. The answer is for one call: the caller can have another
 * root directory or mount namespace at the next.
 */
static bool probe_proc(void)
{
	struct statfs sb;

	if (statfs("/proc/self/fd", &sb) < 0)
		return false;
	if (sb.f_type != PROC_SUPER_MAGIC)
		return false;
	return true;
}

static int fd_path_getfilecon(int fd, const char *pathname, char **con,
			      bool have_proc)
{
	char proc_path[32];
	int rc;

	if (have_proc) {
		rc = snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d",
			      fd);
		if (rc < 0 || (size_t)rc >= sizeof(proc_path))
			return -1;
		return getfilecon_raw(proc_path, con);
	}

	return lgetfilecon_raw(pathname, con);
}

static int fd_path_setfilecon(int fd, const char *pathname, char *con,
			      bool have_proc)
{
	char proc_path[32];
	int rc;

	if (have_proc) {
		rc = snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d",
			      fd);
		if (rc < 0 || (size_t)rc >= sizeof(proc_path))
			return -1;
		return setfilecon_raw(proc_path, con);
	}

	return lsetfilecon_raw(pathname, con);
}

static void restorecon_init(void)
{
	struct selabel_handle *sehandle = NULL;

	if (!fc_sehandle) {
		sehandle = selinux_restorecon_default_handle();
		selinux_restorecon_set_sehandle(sehandle);
	}

	efile_count = 0;
	if (!ignore_mounts)
		efile_count = exclude_non_seclabel_mounts();
}

static pthread_once_t fc_once = PTHREAD_ONCE_INIT;

/*
 * Manage excluded directories:
 *  remove_exclude() - This removes any conflicting entries as there could be
 *                     a case where a non-seclabel fs is mounted on /foo and
 *                     then a seclabel fs is mounted on top of it.
 *                     However if an entry has been added via
 *                     selinux_restorecon_set_exclude_list(3) do not remove.
 *
 *  add_exclude()    - Add a directory/fs to be excluded from labeling. If it
 *                     has already been added, then ignore.
 *
 *  check_excluded() - Check if directory/fs is to be excluded when relabeling.
 *
 *  file_system_count() - Calculates the number of files to be processed.
 *                        The count is only used if SELINUX_RESTORECON_PROGRESS
 *                        is set and a mass relabel is requested.
 *
 *  exclude_non_seclabel_mounts() - Reads /proc/mounts to determine what
 *                                  non-seclabel mounts to exclude from
 *                                  relabeling. restorecon_init() will not
 *                                  call this function if the
 *                                  SELINUX_RESTORECON_IGNORE_MOUNTS
 *                                  flag is set.
 *                                  Setting SELINUX_RESTORECON_IGNORE_MOUNTS
 *                                  is useful where there is a non-seclabel fs
 *                                  mounted on /foo and then a seclabel fs is
 *                                  mounted on a directory below this.
 */
static void remove_exclude(const char *directory)
{
	int i;

	for (i = 0; i < exclude_count; i++) {
		if (strcmp(directory, exclude_lst[i].directory) == 0 &&
		    !exclude_lst[i].caller_excluded) {
			free(exclude_lst[i].directory);
			if (i != exclude_count - 1)
				exclude_lst[i] = exclude_lst[exclude_count - 1];
			exclude_count--;
			return;
		}
	}
}

static int add_exclude(const char *directory, bool who)
{
	struct edir *tmp_list, *current;
	size_t len = 0;
	int i;

	if (directory == NULL || directory[0] != '/') {
		selinux_log(SELINUX_ERROR,
			    "Full path required for exclude: %s.\n", directory);
		errno = EINVAL;
		return -1;
	}

	/* Check if already present. */
	for (i = 0; i < exclude_count; i++) {
		if (strcmp(directory, exclude_lst[i].directory) == 0)
			return 0;
	}

	if (exclude_count >= INT_MAX - 1) {
		selinux_log(SELINUX_ERROR, "Too many directory excludes: %d.\n",
			    exclude_count);
		errno = EOVERFLOW;
		return -1;
	}

	tmp_list = reallocarray(exclude_lst, exclude_count + 1,
				sizeof(struct edir));
	if (!tmp_list)
		goto oom;

	exclude_lst = tmp_list;

	len = strlen(directory);
	while (len > 1 && directory[len - 1] == '/')
		len--;

	current = (exclude_lst + exclude_count);

	current->directory = strndup(directory, len);
	if (!current->directory)
		goto oom;

	current->size = len;
	current->caller_excluded = who;
	exclude_count++;
	return 0;

oom:
	selinux_log(SELINUX_ERROR, "%s:  Out of memory\n", __func__);
	return -1;
}

static int check_excluded(const char *file)
{
	int i;

	for (i = 0; i < exclude_count; i++) {
		if (strncmp(file, exclude_lst[i].directory,
			    exclude_lst[i].size) == 0) {
			if (file[exclude_lst[i].size] == 0 ||
			    file[exclude_lst[i].size] == '/')
				return 1;
		}
	}
	return 0;
}

static uint64_t file_system_count(const char *name)
{
	struct statvfs statvfs_buf;
	uint64_t nfile = 0;

	memset(&statvfs_buf, 0, sizeof(statvfs_buf));
	if (!statvfs(name, &statvfs_buf))
		nfile = statvfs_buf.f_files - statvfs_buf.f_ffree;

	return nfile;
}

/*
 * Check whether fd (with stat buffer sb) is the root of a mount. Use
 * STATX_ATTR_MOUNT_ROOT where available, which also covers a bind mount onto
 * the same file system, otherwise compare with the parent directory.
 */
static bool is_mount_root(int fd, const struct stat *sb)
{
	struct stat parent_sb;

#ifdef STATX_ATTR_MOUNT_ROOT
	struct statx stx;

	if (statx(fd, "", AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW, 0, &stx) == 0 &&
	    (stx.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT))
		return stx.stx_attributes & STATX_ATTR_MOUNT_ROOT;
#endif

	if (fstatat(fd, "..", &parent_sb, 0) < 0)
		return false;

	return parent_sb.st_dev != sb->st_dev || parent_sb.st_ino == sb->st_ino;
}

/*
 * This is called when selinux_restorecon() is first called, and again when
 * the mount table has changed since.
 * Searches /proc/mounts for all file systems that do not support extended
 * attributes and adds them to the exclude directory table.  File systems
 * that support security labels have the seclabel option, return
 * approximate total file count.
 */
static uint64_t exclude_non_seclabel_mounts(void)
{
	struct utsname uts;
	FILE *fp;
	size_t len;
	int index = 0, found = 0;
	uint64_t nfile = 0;
	char *mount_info[4];
	char *buf = NULL, *item, *saveptr, *src, *dst;

	/* Check to see if the kernel supports seclabel */
	if (uname(&uts) == 0 && strverscmp(uts.release, "2.6.30") < 0)
		return 0;
	if (is_selinux_enabled() <= 0)
		return 0;

	if (mounts_fp)
		rewind(mounts_fp);
	else
		mounts_fp = fopen("/proc/mounts", "re");
	fp = mounts_fp;
	if (!fp)
		return 0;

	while (getline(&buf, &len, fp) != -1) {
		found = 0;
		index = 0;
		saveptr = NULL;
		item = strtok_r(buf, " ", &saveptr);
		while (item != NULL) {
			mount_info[index] = item;
			index++;
			if (index == 4)
				break;
			item = strtok_r(NULL, " ", &saveptr);
		}
		if (index < 4) {
			selinux_log(
				SELINUX_ERROR,
				"/proc/mounts record \"%s\" has incorrect format.\n",
				buf);
			continue;
		}

		/*
		 * The kernel writes space, tab, newline and backslash in a
		 * mount point as \ooo octal escapes: decode them in place so
		 * that the entry can match the pathnames being walked.
		 */
		for (src = dst = mount_info[1]; *src; dst++) {
			if (src[0] == '\\' && src[1] >= '0' && src[1] <= '3' &&
			    src[2] >= '0' && src[2] <= '7' && src[3] >= '0' &&
			    src[3] <= '7') {
				*dst = (char)(((src[1] - '0') << 6) |
					      ((src[2] - '0') << 3) |
					      (src[3] - '0'));
				src += 4;
			} else {
				*dst = *src++;
			}
		}
		*dst = '\0';

		/* Remove pre-existing entry */
		remove_exclude(mount_info[1]);

		saveptr = NULL;
		item = strtok_r(mount_info[3], ",", &saveptr);
		while (item != NULL) {
			if (strcmp(item, "seclabel") == 0) {
				found = 1;
				nfile += file_system_count(mount_info[1]);
				break;
			}
			item = strtok_r(NULL, ",", &saveptr);
		}

		/* Exclude mount points without the seclabel option */
		if (!found) {
			if (add_exclude(mount_info[1], !CALLER_EXCLUDED) &&
			    errno == ENOMEM)
				assert(0);
		}
	}

	free(buf);
	/* return estimated #Files + 5% for directories and hard links */
	return nfile * 1.05;
}

/*
 * A call that uses the exclude list starts.  If no other call is using the
 * list and the mount table has changed since it was read, read it again: a
 * program that runs for long, like restorecond, would go on excluding a
 * path where a file system without seclabel was once mounted, and would not
 * exclude a new one.  The kernel reports a change as POLLERR | POLLPRI,
 * once for each open file.
 */
static void exclude_list_get(void)
{
	struct pollfd pfd;
	int i;

	__pthread_mutex_lock(&exclude_mutex);
	if (exclude_users++ == 0 && mounts_fp) {
		pfd.fd = fileno(mounts_fp);
		pfd.events = POLLPRI;
		pfd.revents = 0;
		if (poll(&pfd, 1, 0) > 0 &&
		    (pfd.revents & (POLLERR | POLLPRI))) {
			/* Forget the mounts, and keep what the caller excluded */
			for (i = 0; i < exclude_count;) {
				if (exclude_lst[i].caller_excluded) {
					i++;
					continue;
				}
				free(exclude_lst[i].directory);
				exclude_lst[i] = exclude_lst[--exclude_count];
			}
			efile_count = exclude_non_seclabel_mounts();
		}
	}
	__pthread_mutex_unlock(&exclude_mutex);
}

static void exclude_list_put(void)
{
	__pthread_mutex_lock(&exclude_mutex);
	exclude_users--;
	__pthread_mutex_unlock(&exclude_mutex);
}

/*
 * Returns the path whose specfile entries the digest of the directory
 * @pathname has to cover. This is the path looked up by restorecon_sb(),
 * i.e. @pathname without the alternate rootpath if one is set. Returns NULL
 * if @pathname is not located in the alternate rootpath.
 */
static const char *digest_lookup_path(const char *pathname)
{
	if (!rootpath)
		return pathname;

	if (strncmp(rootpath, pathname, rootpathlen) != 0)
		return NULL;

	pathname += rootpathlen;

	/* An empty path is actually the root dir of the alt root. */
	return pathname[0] == '\0' ? "/" : pathname;
}

/*
 * Called by selinux_restorecon_xattr(3) to build a linked list of entries.
 * The digest is read and removed through @fd, which the caller opened on
 * @directory without following symlinks, as the path may have been replaced
 * since and name another directory by now.
 */
static int add_xattr_entry(int fd, const char *directory, bool delete_nonmatch,
			   bool delete_all)
{
	char *sha1_buf = NULL;
	size_t i;
	int rc;
	enum digest_result digest_result;
	bool match;
	struct dir_xattr *new_entry;
	uint8_t xattr_digest[SHA1_HASH_SIZE];
	uint8_t calculated_digest[SHA1_HASH_SIZE];
	const char *lookup_path;

	if (!directory) {
		errno = EINVAL;
		return -1;
	}

	lookup_path = digest_lookup_path(directory);
	if (!lookup_path) {
		selinux_log(SELINUX_ERROR,
			    "%s is not located in alt_rootpath %s\n", directory,
			    rootpath);
		errno = EINVAL;
		return -1;
	}

	/* The digest is stored on the directory but covers the lookup path. */
	if (fgetxattr(fd, RESTORECON_PARTIAL_MATCH_DIGEST, xattr_digest,
		      SHA1_HASH_SIZE) != SHA1_HASH_SIZE)
		return 1;

	match = selabel_hash_all_partial_matches(fc_sehandle, lookup_path,
						 calculated_digest) &&
		memcmp(xattr_digest, calculated_digest, SHA1_HASH_SIZE) == 0;

	/* Convert entry to a hex encoded string. */
	sha1_buf = malloc(SHA1_HASH_SIZE * 2 + 1);
	if (!sha1_buf)
		goto oom;

	for (i = 0; i < SHA1_HASH_SIZE; i++)
		sprintf((&sha1_buf[i * 2]), "%02x", xattr_digest[i]);

	digest_result = match ? MATCH : NOMATCH;

	if ((delete_nonmatch && !match) || delete_all) {
		digest_result = match ? DELETED_MATCH : DELETED_NOMATCH;
		rc = fremovexattr(fd, RESTORECON_PARTIAL_MATCH_DIGEST);
		if (rc) {
			selinux_log(
				SELINUX_ERROR,
				"Error: %m removing xattr \"%s\" from: %s\n",
				RESTORECON_PARTIAL_MATCH_DIGEST, directory);
			digest_result = ERROR;
		}
	}

	/* Now add entries to link list. */
	new_entry = malloc(sizeof(struct dir_xattr));
	if (!new_entry) {
		free(sha1_buf);
		goto oom;
	}
	new_entry->next = NULL;

	new_entry->directory = strdup(directory);
	if (!new_entry->directory) {
		free(new_entry);
		free(sha1_buf);
		goto oom;
	}

	new_entry->digest = sha1_buf;

	new_entry->result = digest_result;

	if (!dir_xattr_list) {
		dir_xattr_list = new_entry;
		dir_xattr_last = new_entry;
	} else {
		dir_xattr_last->next = new_entry;
		dir_xattr_last = new_entry;
	}

	return 0;

oom:
	selinux_log(SELINUX_ERROR, "%s:  Out of memory\n", __func__);
	return -1;
}

/*
 * Support filespec services filespec_add(), filespec_eval() and
 * filespec_destroy().
 *
 * selinux_restorecon(3) uses filespec services when the
 * SELINUX_RESTORECON_ADD_ASSOC flag is set for adding associations between
 * an inode and a specification.
 */

/*
 * The hash table of associations, hashed by inode number. Chaining is used
 * for collisions, with elements ordered by inode number in each bucket.
 * Each hash bucket has a dummy header.
 */
#define HASH_BITS 16
#define HASH_BUCKETS (1 << HASH_BITS)
#define HASH_MASK (HASH_BUCKETS - 1)

/*
 * An association between an inode and a context.
 */
typedef struct file_spec {
	dev_t dev; /* device number */
	ino_t ino; /* inode number */
	char *con; /* matched context */
	char *file; /* full pathname */
	struct file_spec *next; /* next association in hash bucket chain */
} file_spec_t;

static file_spec_t *fl_head;
static pthread_mutex_t fl_mutex = PTHREAD_MUTEX_INITIALIZER;

/*
 * Try to add an association between an inode and a context. If there is a
 * different context that matched the inode, then use the first context
 * that matched.
 */
static int filespec_add(dev_t dev, ino_t ino, const char *con, const char *file,
			const struct rest_flags *flags)
{
	file_spec_t *prevfl, *fl;
	uint32_t h;
	int ret;
	struct stat sb;

	__pthread_mutex_lock(&fl_mutex);

	if (!fl_head) {
		fl_head = calloc(HASH_BUCKETS, sizeof(file_spec_t));
		if (!fl_head)
			goto oom;
	}

	h = (ino + (ino >> HASH_BITS)) & HASH_MASK;
	for (prevfl = &fl_head[h], fl = fl_head[h].next; fl;
	     prevfl = fl, fl = fl->next) {
		if (ino == fl->ino && dev == fl->dev) {
			ret = lstat(fl->file, &sb);
			if (ret < 0 || sb.st_ino != ino || sb.st_dev != dev) {
				freecon(fl->con);
				free(fl->file);
				fl->file = strdup(file);
				if (!fl->file)
					goto oom;
				fl->con = strdup(con);
				if (!fl->con)
					goto oom;
				goto unlock_1;
			}

			if (strcmp(fl->con, con) == 0)
				goto unlock_1;

			selinux_log(
				SELINUX_ERROR,
				"conflicting specifications for %s and %s, using %s.\n",
				file, fl->file, fl->con);
			free(fl->file);
			fl->file = strdup(file);
			if (!fl->file)
				goto oom;

			__pthread_mutex_unlock(&fl_mutex);

			if (flags->conflicterror) {
				selinux_log(
					SELINUX_ERROR,
					"treating conflicting specifications as an error.\n");
				return -1;
			}
			return 1;
		}

		if (ino > fl->ino)
			break;
	}

	fl = malloc(sizeof(file_spec_t));
	if (!fl)
		goto oom;
	fl->dev = dev;
	fl->ino = ino;
	fl->con = strdup(con);
	if (!fl->con)
		goto oom_freefl;
	fl->file = strdup(file);
	if (!fl->file)
		goto oom_freeflcon;
	fl->next = prevfl->next;
	prevfl->next = fl;

	__pthread_mutex_unlock(&fl_mutex);
	return 0;

oom_freeflcon:
	free(fl->con);
oom_freefl:
	free(fl);
oom:
	__pthread_mutex_unlock(&fl_mutex);
	selinux_log(SELINUX_ERROR, "%s:  Out of memory\n", __func__);
	return -1;
unlock_1:
	__pthread_mutex_unlock(&fl_mutex);
	return 1;
}

/*
 * Evaluate the association hash table distribution.
 */
#ifdef DEBUG
static void filespec_eval(void)
{
	file_spec_t *fl;
	uint32_t h;
	size_t used, nel, len, longest;

	if (!fl_head)
		return;

	used = 0;
	longest = 0;
	nel = 0;
	for (h = 0; h < HASH_BUCKETS; h++) {
		len = 0;
		for (fl = fl_head[h].next; fl; fl = fl->next)
			len++;
		if (len)
			used++;
		if (len > longest)
			longest = len;
		nel += len;
	}

	selinux_log(
		SELINUX_INFO,
		"filespec hash table stats: %zu elements, %zu/%zu buckets used, longest chain length %zu\n",
		nel, used, HASH_BUCKETS, longest);
}
#else
static void filespec_eval(void)
{
}
#endif

/*
 * Destroy the association hash table.
 */
static void filespec_destroy(void)
{
	file_spec_t *fl, *tmp;
	uint32_t h;

	if (!fl_head)
		return;

	for (h = 0; h < HASH_BUCKETS; h++) {
		fl = fl_head[h].next;
		while (fl) {
			tmp = fl;
			fl = fl->next;
			freecon(tmp->con);
			free(tmp->file);
			free(tmp);
		}
		fl_head[h].next = NULL;
	}
	free(fl_head);
	fl_head = NULL;
}

/*
 * Called if SELINUX_RESTORECON_SET_SPECFILE_CTX is not set to check if
 * the type components differ, updating newtypecon if so.
 * Also update user and role components if
 * SELINUX_RESTORECON_SET_USER_ROLE is set.
 */
static int compare_portions(const char *curcon, const char *newcon,
			    bool set_user_role, char **newtypecon)
{
	context_t curctx;
	context_t newctx;
	bool update = false;
	int rc = 0;

	curctx = context_new(curcon);
	if (!curctx) {
		rc = -1;
		goto out;
	}
	newctx = context_new(newcon);
	if (!newctx) {
		context_free(curctx);
		rc = -1;
		goto out;
	}

	if (strcmp(context_type_get(curctx), context_type_get(newctx)) != 0) {
		update = true;
		rc = context_type_set(curctx, context_type_get(newctx));
		if (rc)
			goto err;
	}

	if (set_user_role) {
		if (strcmp(context_user_get(curctx),
			   context_user_get(newctx)) != 0) {
			update = true;
			rc = context_user_set(curctx, context_user_get(newctx));
			if (rc)
				goto err;
		}

		if (strcmp(context_role_get(curctx),
			   context_role_get(newctx)) != 0) {
			update = true;
			rc = context_role_set(curctx, context_role_get(newctx));
			if (rc)
				goto err;
		}
	}

	if (update) {
		*newtypecon = context_to_str(curctx);
		if (!*newtypecon) {
			rc = -1;
			goto err;
		}
	} else {
		*newtypecon = NULL;
	}

err:
	context_free(curctx);
	context_free(newctx);
out:
	return rc;
}

/*
 * Send the record of a label change to syslog.  The owner of a file picks
 * its name, and may pick the label it has on disk, so neither is allowed to
 * close the record and open another one.  Control characters, tab excepted,
 * go out as octal escapes; so do the C1 controls and the line and paragraph
 * separators in their UTF-8 forms.  A backslash in front of three octal
 * digits is escaped as well, so that a name cannot be written to look like
 * the escaped form of a different name.
 */
static void __attribute__((format(printf, 1, 2))) syslog_change(const char *fmt,
								...)
{
	const unsigned char *s;
	char *msg, *buf, *p;
	unsigned int n;
	va_list ap;
	int len;

	va_start(ap, fmt);
	len = vasprintf(&msg, fmt, ap);
	va_end(ap);
	if (len < 0)
		goto oom;

	/* Each byte of the record may grow to the four bytes of an escape. */
	buf = calloc((size_t)len + 1, 4);
	if (!buf) {
		free(msg);
		goto oom;
	}

	s = (const unsigned char *)msg;
	p = buf;
	while (*s) {
		/* How many bytes, starting at s, are to be escaped. */
		if ((s[0] < 0x20 && s[0] != '\t') || s[0] == 0x7f)
			n = 1;
		else if (s[0] == '\\' &&
			 strspn((const char *)s + 1, "01234567") >= 3)
			n = 1;
		else if (s[0] == 0xc2 && s[1] >= 0x80 && s[1] <= 0x9f)
			n = 2;
		else if (s[0] == 0xe2 && s[1] == 0x80 &&
			 (s[2] == 0xa8 || s[2] == 0xa9))
			n = 3;
		else
			n = 0;

		if (!n)
			*p++ = (char)*s++;
		for (; n; n--)
			p += sprintf(p, "\\%03o", *s++);
	}

	syslog(LOG_INFO, "%s\n", buf);

	free(buf);
	free(msg);
	return;

oom:
	selinux_log(SELINUX_ERROR, "%s:  Out of memory\n", __func__);
}

static int restorecon_sb(int fd, const char *pathname, const struct stat *sb,
			 const struct rest_flags *flags, bool first,
			 bool *updated_out)
{
	char *newcon = NULL;
	char *curcon = NULL;
	int rc;
	bool updated = false;
	int saved_errno;
	const char *lookup_path = pathname;

	if (flags->skip_multilink && !S_ISDIR(sb->st_mode) &&
	    sb->st_nlink > 1) {
		selinux_log(SELINUX_INFO,
			    "Skipping %s: file has multiple links\n", pathname);
		return 0;
	}

	if (rootpath) {
		/* The rootpath has to end where a pathname component ends. */
		if (strncmp(rootpath, lookup_path, rootpathlen) != 0 ||
		    (rootpathlen && lookup_path[rootpathlen] != '/' &&
		     lookup_path[rootpathlen] != '\0')) {
			selinux_log(SELINUX_ERROR,
				    "%s is not located in alt_rootpath %s\n",
				    lookup_path, rootpath);
			return -1;
		}
		lookup_path += rootpathlen;
	}

	if (rootpath != NULL && lookup_path[0] == '\0')
		/* this is actually the root dir of the alt root. */
		rc = selabel_lookup_raw(fc_sehandle, &newcon, "/",
					sb->st_mode & S_IFMT);
	else
		rc = selabel_lookup_raw(fc_sehandle, &newcon, lookup_path,
					sb->st_mode & S_IFMT);

	if (rc < 0) {
		if (errno == ENOENT) {
			if (flags->warnonnomatch && first)
				selinux_log(SELINUX_INFO,
					    "Warning no default label for %s\n",
					    lookup_path);

			return 0; /* no match, but not an error */
		}

		return -1;
	}

	if (flags->progress) {
		const unsigned STAR_COUNT = 1024;
		uint64_t fc_count_local;

		fc_count_local =
			__atomic_add_fetch(&fc_count, 1, __ATOMIC_RELAXED);

		if (fc_count_local % STAR_COUNT == 0) {
			__pthread_mutex_lock(&progress_mutex);
			if (progress_total > 0) {
				float pc = (fc_count_local < progress_total) ?
						   (100.0 * fc_count_local /
						    progress_total) :
						   100;
				fprintf(stdout, "\r%-.1f%%", (double)pc);
			} else {
				fprintf(stdout, "\r%" PRIu64 "k",
					fc_count_local / STAR_COUNT);
			}
			fflush(stdout);
			__pthread_mutex_unlock(&progress_mutex);
		}
	}

	if (flags->add_assoc) {
		rc = filespec_add(sb->st_dev, sb->st_ino, newcon, pathname,
				  flags);

		if (rc < 0) {
			selinux_log(SELINUX_ERROR, "filespec_add error: %s\n",
				    pathname);
			freecon(newcon);
			return -1;
		}

		if (rc > 0) {
			/* Already an association and it took precedence. */
			freecon(newcon);
			return 0;
		}
	}

	if (flags->log_matches)
		selinux_log(SELINUX_INFO, "%s matched by %s\n", pathname,
			    newcon);

	if (fd_path_getfilecon(fd, pathname, &curcon, flags->have_proc) < 0) {
		/* Ignore files removed during relabeling if ignore_noent is set */
		if (flags->ignore_noent && errno == ENOENT)
			goto out;
		if (errno != ENODATA)
			goto err;

		curcon = NULL;
	}

	if (curcon == NULL || strcmp(curcon, newcon) != 0) {
		if (!flags->set_specctx && curcon &&
		    (is_context_customizable(curcon) > 0)) {
			if (flags->verbose) {
				selinux_log(
					SELINUX_INFO,
					"%s not reset as customized by admin to %s\n",
					pathname, curcon);
			}
			goto out;
		}

		if (!flags->set_specctx && curcon) {
			char *newtypecon;

			/* If types are different then update newcon.
			 * Also update if SELINUX_RESTORECON_SET_USER_ROLE
			 * is set and user or role differs.
			 */
			rc = compare_portions(curcon, newcon,
					      flags->set_user_role,
					      &newtypecon);
			if (rc)
				goto err;

			if (newtypecon) {
				freecon(newcon);
				newcon = newtypecon;
			} else {
				goto out;
			}
		}

		if (!flags->nochange) {
			if (fd_path_setfilecon(fd, pathname, newcon,
					       flags->have_proc) < 0) {
				/* Ignore files removed during relabeling if ignore_noent is set */
				if (flags->ignore_noent && errno == ENOENT) {
					goto out;
				} else if (errno == EROFS) {
					selinux_log(
						SELINUX_INFO,
						"Read only filesystem, relabel not possible: %s\n",
						pathname);
					goto out;
				} else {
					goto err;
				}
			}

			updated = true;
		}

		if (flags->verbose)
			selinux_log(SELINUX_INFO, "%s %s from %s to %s\n",
				    updated ? "Relabeled" : "Would relabel",
				    pathname, curcon ? curcon : "<no context>",
				    newcon);

		if (flags->syslog_changes && !flags->nochange) {
			if (curcon)
				syslog_change("relabeling %s from %s to %s",
					      pathname, curcon, newcon);
			else
				syslog_change("labeling %s to %s", pathname,
					      newcon);
		}

		/* Note: relabel counting handled by caller */
	}

out:
	if (updated_out)
		*updated_out = updated;
	rc = 0;
out1:
	saved_errno = errno;
	freecon(curcon);
	freecon(newcon);
	errno = saved_errno;
	return rc;
err:
	selinux_log(SELINUX_ERROR, "Could not set context for %s:  %m\n",
		    pathname);
	rc = -1;
	goto out1;
}

/*
 * Returns true if the digest of all partial matched contexts is the same as
 * the one saved by setxattr. Otherwise returns false and sets @have_digest
 * to indicate if @digest_out was set to the digest to apply after
 * relabeling this directory, and @stale_digest to indicate if the directory
 * carries a saved digest that does not match.
 */
static bool check_context_match_for_dir(const char *pathname,
					uint8_t digest_out[SHA1_HASH_SIZE],
					bool *have_digest, bool *stale_digest)
{
	uint8_t read_digest[SHA1_HASH_SIZE];
	const char *lookup_path;
	bool have_read;

	*have_digest = false;
	*stale_digest = false;

	/* restorecon_sb() reports a path outside of the alternate rootpath. */
	lookup_path = digest_lookup_path(pathname);
	if (!lookup_path)
		return false;

	/* The digest is stored on the directory but covers the lookup path. */
	have_read = getxattr(pathname, RESTORECON_PARTIAL_MATCH_DIGEST,
			     read_digest, SHA1_HASH_SIZE) == SHA1_HASH_SIZE;

	/* Save digest of all matched contexts for the current directory. */
	if (selabel_hash_all_partial_matches(fc_sehandle, lookup_path,
					     digest_out)) {
		if (have_read &&
		    memcmp(read_digest, digest_out, SHA1_HASH_SIZE) == 0)
			return true;
		*have_digest = true;
	}

	*stale_digest = have_read;
	return false;
}

struct walk_level {
	DIR *dirp;
	dev_t dev;
	ino_t ino;
	size_t pathlen;
	uint8_t digest[SHA1_HASH_SIZE];
	bool write_digest;
};

struct rest_state {
	struct rest_flags flags;
	dev_t dev_num;
	struct statfs sfsb;
	bool ignore_digest;
	bool setrestorecondigest;
	bool parallel;

	struct walk_level *stack;
	size_t depth;
	size_t stack_cap;
	char pathbuf[PATH_MAX];

	int root_fd;
	struct stat root_sb;

	bool abort;
	int error;
	long unsigned skipped_errors;
	long unsigned relabeled_files;
	int saved_errno;
	size_t active_relabels;
	pthread_mutex_t mutex;
	pthread_cond_t idle;
};

static int walk_push(struct rest_state *st, int rdfd, dev_t dev, ino_t ino,
		     size_t pathlen)
{
	struct walk_level *wl;
	DIR *dirp;

	if (st->depth == st->stack_cap) {
		size_t ncap = st->stack_cap ? st->stack_cap * 2 : 16;
		struct walk_level *n =
			reallocarray(st->stack, ncap, sizeof(*st->stack));
		if (!n) {
			int saved_errno = errno;
			close(rdfd);
			errno = saved_errno;
			return -1;
		}
		st->stack = n;
		st->stack_cap = ncap;
	}

	dirp = fdopendir(rdfd);
	if (!dirp) {
		int saved_errno = errno;
		close(rdfd);
		errno = saved_errno;
		return -1;
	}

	wl = &st->stack[st->depth];
	wl->dirp = dirp;
	wl->dev = dev;
	wl->ino = ino;
	wl->pathlen = pathlen;
	wl->write_digest = false;
	st->depth++;
	return 0;
}

static inline void prune_pathbuf(struct rest_state *st)
{
	if (st->depth)
		st->pathbuf[st->stack[st->depth - 1].pathlen] = '\0';
}

static void walk_pop(struct rest_state *st)
{
	if (st->depth == 0)
		return;
	st->depth--;
	closedir(st->stack[st->depth].dirp);
	prune_pathbuf(st);
}

static void walk_free(struct rest_state *st)
{
	while (st->depth)
		walk_pop(st);
	free(st->stack);
	st->stack = NULL;
	st->stack_cap = 0;
}

static size_t walk_path_append(struct rest_state *st, const char *name)
{
	size_t base = st->stack[st->depth - 1].pathlen;
	size_t nlen = strlen(name);
	bool need_slash = (base > 0 && st->pathbuf[base - 1] != '/');
	size_t total = base + (need_slash ? 1 : 0) + nlen;

	if (total >= sizeof(st->pathbuf))
		return (size_t)-1;

	if (need_slash)
		st->pathbuf[base++] = '/';
	memcpy(st->pathbuf + base, name, nlen);
	st->pathbuf[base + nlen] = '\0';
	return base + nlen;
}

static bool walk_is_cycle(const struct rest_state *st, dev_t dev, ino_t ino)
{
	for (size_t i = 0; i < st->depth; i++)
		if (st->stack[i].dev == dev && st->stack[i].ino == ino)
			return true;
	return false;
}

static bool note_walk_error(struct rest_state *state, int error)
{
	if ((state->flags.abort_on_error || !state->flags.count_errors) &&
	    !state->saved_errno)
		state->saved_errno = error;
	if (state->flags.abort_on_error) {
		state->error = -1;
		state->abort = true;
		return true;
	}
	if (state->flags.count_errors)
		state->skipped_errors++;
	else
		state->error = -1;
	return false;
}

/*
 * Map a dirent d_type to the matching S_IF* file-type bits, or 0 if d_type
 * is not informative (e.g. DT_UNKNOWN on filesystems that do not fill it in).
 */
static mode_t d_type_to_mode(unsigned char d_type)
{
	switch (d_type) {
	case DT_REG:
		return S_IFREG;
	case DT_DIR:
		return S_IFDIR;
	case DT_LNK:
		return S_IFLNK;
	case DT_FIFO:
		return S_IFIFO;
	case DT_SOCK:
		return S_IFSOCK;
	case DT_BLK:
		return S_IFBLK;
	case DT_CHR:
		return S_IFCHR;
	default:
		return 0;
	}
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
		int saved_errno = errno;
		close(fd);
		errno = saved_errno;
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
			int saved_errno = errno;
			close(nfd);
			errno = saved_errno;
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
				if (nfd < 0) {
					int err = errno;
					struct stat st;

					/*
					 * O_NOFOLLOW | O_DIRECTORY on a
					 * symlink yields ENOTDIR; report
					 * ELOOP so the caller can tell an
					 * unfollowed intermediate symlink
					 * from a genuine non-directory, and
					 * so the fallback matches openat2's
					 * RESOLVE_NO_SYMLINKS.
					 */
					if (err == ENOTDIR &&
					    fstatat(dfd, cur, &st,
						    AT_SYMLINK_NOFOLLOW) == 0 &&
					    S_ISLNK(st.st_mode))
						err = ELOOP;
					close(dfd);
					free(copy);
					errno = err;
					return -1;
				}
				close(dfd);
				dfd = nfd;
				cur = next;
				continue;
			}
		}

		nfd = open_final(dfd, cur, sb);
		int saved_errno = errno;
		close(dfd);
		free(copy);
		errno = saved_errno;
		return nfd;
	}

	nfd = open_final(dfd, NULL, sb);
	int saved_errno = errno;
	close(dfd);
	free(copy);
	errno = saved_errno;
	return nfd;
}

/*
 * Returns 1 if we successfully filled ent_* with the next entry
 * to process, 0 on end-of-walk, or -1 after recording an aborting
 * traversal error in state.
 */
static int walk_next(struct rest_state *state, int *ent_fd, int *rd_fd,
		     struct stat *ent_sb, char *ent_path, size_t ent_path_sz,
		     size_t *ent_pathlen)
{
	if (state->abort)
		return 0;

	if (state->root_fd >= 0) {
		int fd = state->root_fd;

		state->root_fd = -1;
		*ent_fd = fd;
		*ent_sb = state->root_sb;
		*ent_pathlen = strlen(state->pathbuf);
		strlcpy(ent_path, state->pathbuf, ent_path_sz);
		*rd_fd = -1;
		if (S_ISDIR(state->root_sb.st_mode) &&
		    !check_excluded(state->pathbuf)) {
			*rd_fd = openat(fd, ".",
					O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
						O_CLOEXEC);
			if (*rd_fd < 0 &&
			    (!state->flags.ignore_noent || errno != ENOENT)) {
				selinux_log(SELINUX_ERROR,
					    "Could not read %s: %m\n",
					    state->pathbuf);
				note_walk_error(state, errno);
			}
		}
		return 1;
	}

	while (state->depth) {
		if (state->abort)
			return 0;

		struct walk_level *top = &state->stack[state->depth - 1];
		int pdfd = dirfd(top->dirp);
		struct dirent *de;

		errno = 0;
		de = readdir(top->dirp);
		if (!de) {
			if (errno) {
				int saved_errno = errno;
				selinux_log(
					SELINUX_ERROR,
					"Could not read directory %s: %m.\n",
					state->pathbuf);
				walk_pop(state);
				if (note_walk_error(state, saved_errno))
					return -1;
				continue;
			}
			/* Enumeration can finish while another worker is relabeling. */
			if (top->write_digest && state->setrestorecondigest &&
			    !state->flags.nochange && state->parallel &&
			    state->active_relabels) {
				pthread_cond_wait(&state->idle, &state->mutex);
				/* Another worker may have popped or grown the stack. */
				continue;
			}
			/* All relabel results are recorded before publishing a digest. */
			if (top->write_digest && state->setrestorecondigest &&
			    !state->flags.nochange && !state->error &&
			    !state->skipped_errors &&
			    fsetxattr(dirfd(top->dirp),
				      RESTORECON_PARTIAL_MATCH_DIGEST,
				      top->digest, SHA1_HASH_SIZE, 0) < 0) {
				selinux_log(SELINUX_ERROR,
					    "Could not set digest on %s: %m\n",
					    state->pathbuf);
			}
			walk_pop(state);
			continue;
		}

		if (de->d_name[0] == '.' &&
		    (de->d_name[1] == '\0' ||
		     (de->d_name[1] == '.' && de->d_name[2] == '\0')))
			continue;

		size_t plen = walk_path_append(state, de->d_name);
		if (plen == (size_t)-1) {
			selinux_log(
				SELINUX_ERROR,
				"Path name too long under %.*s, skipping.\n",
				(int)top->pathlen, state->pathbuf);
			errno = ENAMETOOLONG;
			if (note_walk_error(state, ENAMETOOLONG))
				return -1;
			continue;
		}

		int fd = openat(pdfd, de->d_name,
				O_PATH | O_NOFOLLOW | O_CLOEXEC);
		if (fd < 0) {
			if (!state->flags.ignore_noent || errno != ENOENT) {
				selinux_log(SELINUX_ERROR,
					    "Could not open %s: %m.\n",
					    state->pathbuf);
				state->pathbuf[top->pathlen] = '\0';
				if (note_walk_error(state, errno))
					return -1;
				continue;
			}
			state->pathbuf[top->pathlen] = '\0';
			continue;
		}

		/*
		 * Skip fstat() when d_type already gives the file type and
		 * none of xdev (st_dev), add_assoc (st_ino), or
		 * skip_multilink (st_nlink) are needed.
		 * Directories always fstat for cycle detection and walk_push().
		 */
		mode_t mode_from_dtype = d_type_to_mode(de->d_type);
		bool need_fstat =
			mode_from_dtype == 0 || S_ISDIR(mode_from_dtype) ||
			state->flags.set_xdev || state->flags.add_assoc ||
			state->flags.skip_multilink;

		if (need_fstat) {
			if (fstat(fd, ent_sb) < 0) {
				int saved_errno = errno;
				selinux_log(SELINUX_ERROR,
					    "Could not stat %s: %m.\n",
					    state->pathbuf);
				close(fd);
				state->pathbuf[top->pathlen] = '\0';
				if (note_walk_error(state, saved_errno))
					return -1;
				continue;
			}
		} else {
			memset(ent_sb, 0, sizeof(*ent_sb));
			ent_sb->st_mode = mode_from_dtype;
		}

		int rdfd = -1;
		if (S_ISDIR(ent_sb->st_mode) &&
		    (!state->flags.set_xdev ||
		     ent_sb->st_dev == state->dev_num) &&
		    !check_excluded(state->pathbuf)) {
			rdfd = openat(fd, ".",
				      O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
					      O_CLOEXEC);
			if (rdfd < 0 &&
			    (!state->flags.ignore_noent || errno != ENOENT)) {
				selinux_log(SELINUX_ERROR,
					    "Could not open %s: %m.\n",
					    state->pathbuf);
				/*
				 * Even if we cannot open the directory for
				 * reading, we want to relabel the directory
				 * itself.
				 */
				(void)note_walk_error(state, errno);
			}
		}

		strlcpy(ent_path, state->pathbuf, ent_path_sz);
		*ent_pathlen = plen;
		*ent_fd = fd;
		*rd_fd = rdfd;

		if (rdfd < 0)
			state->pathbuf[top->pathlen] = '\0';

		return 1;
	}

	return 0;
}

static void *selinux_restorecon_thread(void *arg)
{
	struct rest_state *state = arg;
	int error, rc;
	int ent_fd, rd_fd;
	struct stat ent_sb;
	size_t ent_pathlen;
	char ent_path[PATH_MAX];
	bool first = false;

	if (state->parallel)
		__pthread_mutex_lock(&state->mutex);

	if (state->root_fd >= 0)
		first = true;

	while ((rc = walk_next(state, &ent_fd, &rd_fd, &ent_sb, ent_path,
			       sizeof(ent_path), &ent_pathlen)) == 1) {
		if (state->abort) {
			close(ent_fd);
			if (rd_fd >= 0)
				close(rd_fd);
			goto unlock;
		}

		bool is_dir = S_ISDIR(ent_sb.st_mode);
		bool descend = (rd_fd >= 0);

		/* Emulate FTS_XDEV behavior */
		if (state->flags.set_xdev && ent_sb.st_dev != state->dev_num) {
			bool other_fs = true;

#ifdef STATX_ATTR_MOUNT_ROOT
			/*
			 * A directory with another device number starts
			 * another file system. Anything else was found in a
			 * directory of this file system and belongs to it
			 * unless it is a mount point itself: overlayfs
			 * without xino reports the device number of the
			 * underlying layer for every non-directory. Skip it
			 * as well if the kernel cannot tell.
			 */
			struct statx stx;

			if (!is_dir &&
			    statx(ent_fd, "", AT_EMPTY_PATH, 0, &stx) == 0 &&
			    (stx.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT) &&
			    !(stx.stx_attributes & STATX_ATTR_MOUNT_ROOT))
				other_fs = false;
#endif

			if (other_fs) {
				close(ent_fd);
				if (rd_fd >= 0)
					close(rd_fd);
				prune_pathbuf(state);
				continue;
			}
		}

		if (is_dir) {
			if (descend && walk_is_cycle(state, ent_sb.st_dev,
						     ent_sb.st_ino)) {
				selinux_log(SELINUX_WARNING,
					    "Directory cycle on %s.\n",
					    ent_path);
				close(ent_fd);
				close(rd_fd);
				prune_pathbuf(state);
				continue;
			}

			if (state->sfsb.f_type == SYSFS_MAGIC &&
			    !selabel_partial_match(fc_sehandle, ent_path)) {
				close(ent_fd);
				if (rd_fd >= 0)
					close(rd_fd);
				prune_pathbuf(state);
				continue;
			}

			if (check_excluded(ent_path)) {
				close(ent_fd);
				if (rd_fd >= 0)
					close(rd_fd);
				prune_pathbuf(state);
				continue;
			}

			uint8_t digest[SHA1_HASH_SIZE];
			bool have_digest = false, stale_digest = false;

			if (descend && state->setrestorecondigest &&
			    check_context_match_for_dir(ent_path, digest,
							&have_digest,
							&stale_digest) &&
			    !state->ignore_digest) {
				selinux_log(
					SELINUX_INFO,
					"Skipping restorecon on directory(%s)\n",
					ent_path);
				close(ent_fd);
				close(rd_fd);
				prune_pathbuf(state);
				continue;
			}

			/*
			 * A saved digest that does not match stops describing
			 * the labels below as soon as one of them is changed,
			 * and the new digest is only written if the whole walk
			 * completes without error. Remove it before relabeling
			 * so that a failed or interrupted walk cannot leave it
			 * behind to match an earlier specification again.
			 *
			 * The digest only saves time and never keeps a file
			 * from being relabeled. A caller that may relabel
			 * the files need not have CAP_SYS_ADMIN, which
			 * removing the digest takes. Say so and relabel them
			 * all the same: the digest then stays, as it does in
			 * a walk that does not process digests at all, which
			 * never gets here.
			 */
			if (stale_digest && !state->flags.nochange &&
			    fremovexattr(rd_fd,
					 RESTORECON_PARTIAL_MATCH_DIGEST) < 0 &&
			    errno != ENODATA) {
				selinux_log(
					SELINUX_ERROR,
					"Could not remove digest on %s: %m\n",
					ent_path);
			}

			if (descend) {
				if (walk_push(state, rd_fd, ent_sb.st_dev,
					      ent_sb.st_ino, ent_pathlen) < 0) {
					if (!state->saved_errno)
						state->saved_errno = errno;
					close(ent_fd);
					state->error = -1;
					state->abort = true;
					goto unlock;
				}

				if (have_digest) {
					struct walk_level *wl =
						&state->stack[state->depth - 1];

					memcpy(wl->digest, digest,
					       SHA1_HASH_SIZE);
					wl->write_digest = true;
				}
			}
		}

		if (state->parallel) {
			state->active_relabels++;
			__pthread_mutex_unlock(&state->mutex);
		}

		bool updated = false;
		error = restorecon_sb(ent_fd, ent_path, &ent_sb, &state->flags,
				      first, &updated);
		int saved_errno = errno;
		close(ent_fd);

		if (state->parallel) {
			__pthread_mutex_lock(&state->mutex);
			state->active_relabels--;
			if (!state->active_relabels)
				pthread_cond_broadcast(&state->idle);
			if (state->abort)
				goto unlock;
		}

		first = false;
		if (error) {
			if (note_walk_error(state, saved_errno))
				goto unlock;
		} else if (updated && state->flags.count_relabeled) {
			state->relabeled_files++;
		}
	}

	if (rc < 0) {
		state->error = -1;
		state->abort = true;
	}

unlock:
	if (state->parallel)
		__pthread_mutex_unlock(&state->mutex);
	return NULL;
}

static int restorecon_tree(const char *pathname_orig,
			   unsigned int restorecon_flags, size_t nthreads)
{
	struct rest_state state;
	int top_fd;
	int saved_errno;

	state.flags.nochange =
		(restorecon_flags & SELINUX_RESTORECON_NOCHANGE) ? true : false;
	state.flags.verbose =
		(restorecon_flags & SELINUX_RESTORECON_VERBOSE) ? true : false;
	state.flags.progress =
		(restorecon_flags & SELINUX_RESTORECON_PROGRESS) ? true : false;
	state.flags.mass_relabel =
		(restorecon_flags & SELINUX_RESTORECON_MASS_RELABEL) ? true :
								       false;
	state.flags.recurse =
		(restorecon_flags & SELINUX_RESTORECON_RECURSE) ? true : false;
	state.flags.set_specctx =
		(restorecon_flags & SELINUX_RESTORECON_SET_SPECFILE_CTX) ?
			true :
			false;
	state.flags.set_user_role =
		(restorecon_flags & SELINUX_RESTORECON_SET_USER_ROLE) ? true :
									false;
	state.flags.userealpath =
		(restorecon_flags & SELINUX_RESTORECON_REALPATH) ? true : false;
	state.flags.set_xdev =
		(restorecon_flags & SELINUX_RESTORECON_XDEV) ? true : false;
	state.flags.add_assoc =
		(restorecon_flags & SELINUX_RESTORECON_ADD_ASSOC) ? true :
								    false;
	state.flags.abort_on_error =
		(restorecon_flags & SELINUX_RESTORECON_ABORT_ON_ERROR) ? true :
									 false;
	state.flags.syslog_changes =
		(restorecon_flags & SELINUX_RESTORECON_SYSLOG_CHANGES) ? true :
									 false;
	state.flags.log_matches =
		(restorecon_flags & SELINUX_RESTORECON_LOG_MATCHES) ? true :
								      false;
	state.flags.ignore_noent =
		(restorecon_flags & SELINUX_RESTORECON_IGNORE_NOENTRY) ? true :
									 false;
	state.flags.warnonnomatch = true;
	state.flags.have_proc = probe_proc();
	state.flags.conflicterror =
		(restorecon_flags & SELINUX_RESTORECON_CONFLICT_ERROR) ? true :
									 false;
	state.ignore_digest =
		(restorecon_flags & SELINUX_RESTORECON_IGNORE_DIGEST) ? true :
									false;
	state.flags.count_errors =
		(restorecon_flags & SELINUX_RESTORECON_COUNT_ERRORS) ? true :
								       false;
	state.flags.count_relabeled =
		(restorecon_flags & SELINUX_RESTORECON_COUNT_RELABELED) ? true :
									  false;
	state.flags.skip_multilink =
		(restorecon_flags & SELINUX_RESTORECON_SKIP_MULTILINK) ? true :
									 false;
	state.setrestorecondigest = true;

	state.abort = false;
	state.error = 0;
	state.skipped_errors = 0;
	state.relabeled_files = 0;
	state.saved_errno = 0;
	state.active_relabels = 0;
	state.stack = NULL;
	state.depth = 0;
	state.stack_cap = 0;
	state.root_fd = -1;

	struct stat sb;
	char *pathname = NULL, *pathdnamer = NULL, *pathdname, *pathbname;
	int error;

	fc_count = 0;
	progress_total = 0;
	skipped_errors = 0;
	relabeled_files = 0;

	if (state.flags.verbose && state.flags.progress)
		state.flags.verbose = false;

	if (!fc_sehandle)
		return -1;

	/*
	 * Load the customizable types before the tree walk: the walk keeps
	 * a descriptor open per directory level, so the owner of a deep
	 * tree could otherwise make the load fail.  If the list cannot be
	 * read now, warn and go on: a file with a customizable type is then
	 * relabeled unless a later check, which retries the load, succeeds.
	 */
	if (!state.flags.set_specctx && selinux_customizable_types_load() < 0 &&
	    errno != ENOENT)
		selinux_log(
			SELINUX_WARNING,
			"Could not read %s: %m; customizable types may be reset\n",
			selinux_customizable_types_path());

	/*
	 * If selabel_no_digest = true then no digest has been requested by
	 * an external selabel_open(3) call.
	 */
	if (selabel_no_digest ||
	    (restorecon_flags & SELINUX_RESTORECON_SKIP_DIGEST))
		state.setrestorecondigest = false;

	if (!__pthread_supported) {
		if (nthreads != 1) {
			nthreads = 1;
			selinux_log(
				SELINUX_WARNING,
				"Threading functionality not available, falling back to 1 thread.");
		}
	} else if (nthreads == 0) {
		long nproc = sysconf(_SC_NPROCESSORS_ONLN);

		if (nproc > 0) {
			nthreads = nproc;
		} else {
			nthreads = 1;
			selinux_log(
				SELINUX_WARNING,
				"Unable to detect CPU count, falling back to 1 thread.");
		}
	}

	/*
	 * Convert passed-in pathname to canonical pathname by resolving
	 * realpath of containing dir, then appending last component name.
	 */
	if (state.flags.userealpath) {
		char *basename_cpy = strdup(pathname_orig);
		if (!basename_cpy)
			goto realpatherr;
		pathbname = basename(basename_cpy);
		if (!strcmp(pathbname, "/") || !strcmp(pathbname, ".") ||
		    !strcmp(pathbname, "..")) {
			pathname = realpath(pathname_orig, NULL);
			if (!pathname) {
				free(basename_cpy);
				/* missing parent directory */
				if (state.flags.ignore_noent &&
				    errno == ENOENT) {
					return 0;
				}
				goto realpatherr;
			}
		} else {
			char *dirname_cpy = strdup(pathname_orig);
			if (!dirname_cpy) {
				free(basename_cpy);
				goto realpatherr;
			}
			pathdname = dirname(dirname_cpy);
			pathdnamer = realpath(pathdname, NULL);
			free(dirname_cpy);
			if (!pathdnamer) {
				free(basename_cpy);
				if (state.flags.ignore_noent &&
				    errno == ENOENT) {
					return 0;
				}
				goto realpatherr;
			}
			if (!strcmp(pathdnamer, "/"))
				error = asprintf(&pathname, "/%s", pathbname);
			else
				error = asprintf(&pathname, "%s/%s", pathdnamer,
						 pathbname);
			if (error < 0) {
				free(basename_cpy);
				goto oom;
			}
		}
		free(basename_cpy);
	} else {
		pathname = strdup(pathname_orig);
		if (!pathname)
			goto oom;
	}

	top_fd = safe_open(pathname, &sb);
	if (top_fd < 0) {
		if (state.flags.ignore_noent && errno == ENOENT) {
			free(pathdnamer);
			free(pathname);
			return 0;
		} else {
			if (errno == ELOOP)
				selinux_log(
					SELINUX_ERROR,
					"%s: an intermediate path component is a symbolic link (not followed)\n",
					pathname);
			else
				selinux_log(SELINUX_ERROR,
					    "open(%s) failed: %m\n", pathname);
			error = -1;
			goto cleanup;
		}
	}

	/* Skip digest if not a directory */
	if (!S_ISDIR(sb.st_mode))
		state.setrestorecondigest = false;

	if (!state.flags.recurse) {
		if (check_excluded(pathname)) {
			close(top_fd);
			error = 0;
			goto cleanup;
		}

		bool updated = false;
		error = restorecon_sb(top_fd, pathname, &sb, &state.flags, true,
				      &updated);
		saved_errno = errno;
		if (updated && state.flags.count_relabeled) {
			state.relabeled_files++;
		}
		close(top_fd);
		errno = saved_errno;
		goto cleanup;
	}

	/* Obtain fs type */
	memset(&state.sfsb, 0, sizeof(state.sfsb));
	if (!S_ISLNK(sb.st_mode) && fstatfs(top_fd, &state.sfsb) < 0) {
		saved_errno = errno;
		selinux_log(SELINUX_ERROR, "statfs(%s) failed: %m\n", pathname);
		error = -1;
		close(top_fd);
		errno = saved_errno;
		goto cleanup;
	}

	/*
	 * Show a percentage when the walk starts at the root of a mount and
	 * stays on that file system (e.g. setfiles, also when fixfiles -M runs
	 * it on a bind mount), and for a mass relabel. In the first case, the
	 * total is the number of used inodes of the file system. That is
	 * only an estimate: too high if the mount is a subtree of the file
	 * system or if files are skipped, too low with many hard links.
	 * Otherwise, a mass relabel uses the total of all file systems, and
	 * anything else keeps showing the number of files processed.
	 */
	if (state.flags.progress) {
		if (state.flags.set_xdev && S_ISDIR(sb.st_mode) &&
		    state.sfsb.f_files > 0 &&
		    state.sfsb.f_files >= state.sfsb.f_ffree &&
		    is_mount_root(top_fd, &sb))
			progress_total =
				state.sfsb.f_files - state.sfsb.f_ffree;
		else if (state.flags.mass_relabel)
			progress_total = efile_count;
	}

	/* Skip digest on in-memory filesystems and /sys */
	if ((uint32_t)state.sfsb.f_type == (uint32_t)RAMFS_MAGIC ||
	    state.sfsb.f_type == TMPFS_MAGIC ||
	    state.sfsb.f_type == SYSFS_MAGIC)
		state.setrestorecondigest = false;

	state.dev_num = sb.st_dev;

	if (strlcpy(state.pathbuf, pathname, sizeof(state.pathbuf)) >=
	    sizeof(state.pathbuf)) {
		selinux_log(SELINUX_ERROR, "Path name too long: %s.\n",
			    pathname);
		close(top_fd);
		errno = ENAMETOOLONG;
		error = -1;
		goto cleanup;
	}
	state.root_fd = top_fd;
	state.root_sb = sb;

	if (nthreads == 1) {
		state.parallel = false;
		selinux_restorecon_thread(&state);
	} else {
		size_t i;
		int rc;
		pthread_t self = pthread_self();
		pthread_t *threads = NULL;

		threads = calloc(nthreads - 1, sizeof(*threads));
		if (!threads)
			goto oom;

		rc = pthread_mutex_init(&state.mutex, NULL);
		if (rc) {
			free(threads);
			errno = rc;
			error = -1;
			goto cleanup;
		}
		rc = pthread_cond_init(&state.idle, NULL);
		if (rc) {
			__pthread_mutex_destroy(&state.mutex);
			free(threads);
			errno = rc;
			error = -1;
			goto cleanup;
		}

		state.parallel = true;
		/*
		 * Start (nthreads - 1) threads - the main thread is going to
		 * take part, too.
		 */
		for (i = 0; i < nthreads - 1; i++) {
			if (pthread_create(&threads[i], NULL,
					   selinux_restorecon_thread, &state)) {
				/*
				 * If any thread fails to be created, just mark
				 * it as such and let the successfully created
				 * threads do the job. In the worst case the
				 * main thread will do everything, but that's
				 * still better than to give up.
				 */
				threads[i] = self;
			}
		}

		/* Let's join in on the fun! */
		selinux_restorecon_thread(&state);

		/* Now wait for all threads to finish. */
		for (i = 0; i < nthreads - 1; i++) {
			/* Skip threads that failed to be created. */
			if (pthread_equal(threads[i], self))
				continue;
			pthread_join(threads[i], NULL);
		}
		free(threads);

		pthread_cond_destroy(&state.idle);
		__pthread_mutex_destroy(&state.mutex);
	}

	error = state.error;
	skipped_errors = state.skipped_errors;

	if (state.flags.progress &&
	    (state.flags.mass_relabel || progress_total > 0))
		fprintf(stdout, "\r%s 100.0%%\n", pathname);

	errno = state.saved_errno;
cleanup:
	saved_errno = errno;
	if (state.root_fd >= 0)
		close(state.root_fd);
	walk_free(&state);
	relabeled_files = state.relabeled_files;
	if (state.flags.add_assoc) {
		if (state.flags.verbose)
			filespec_eval();
		filespec_destroy();
	}
	free(pathdnamer);
	free(pathname);
	errno = saved_errno;
	return error;

oom:
	selinux_log(SELINUX_ERROR, "%s:  Out of memory\n", __func__);
	error = -1;
	goto cleanup;

realpatherr:
	selinux_log(
		SELINUX_ERROR,
		"SELinux: Could not get canonical path for %s restorecon: %m.\n",
		pathname_orig);
	error = -1;
	goto cleanup;
}

static int selinux_restorecon_common(const char *pathname_orig,
				     unsigned int restorecon_flags,
				     size_t nthreads)
{
	int rc;

	ignore_mounts = (restorecon_flags & SELINUX_RESTORECON_IGNORE_MOUNTS) ?
				true :
				false;
	__selinux_once(fc_once, restorecon_init);

	exclude_list_get();
	rc = restorecon_tree(pathname_orig, restorecon_flags, nthreads);
	exclude_list_put();
	return rc;
}

/*
 * Public API
 */

/* selinux_restorecon(3) - Main function that is responsible for labeling */
int selinux_restorecon(const char *pathname_orig, unsigned int restorecon_flags)
{
	return selinux_restorecon_common(pathname_orig, restorecon_flags, 1);
}

/* selinux_restorecon_parallel(3) - Parallel version of selinux_restorecon(3) */
int selinux_restorecon_parallel(const char *pathname_orig,
				unsigned int restorecon_flags, size_t nthreads)
{
	return selinux_restorecon_common(pathname_orig, restorecon_flags,
					 nthreads);
}

/* selinux_restorecon_set_sehandle(3) is called to set the global fc handle */
void selinux_restorecon_set_sehandle(struct selabel_handle *hndl)
{
	char **specfiles;
	unsigned char *fc_digest;
	size_t num_specfiles, fc_digest_len;

	if (fc_sehandle) {
		selabel_close(fc_sehandle);
	}

	fc_sehandle = hndl;
	if (!fc_sehandle)
		return;

	/* Check if digest requested in selabel_open(3), if so use it. */
	if (selabel_digest(fc_sehandle, &fc_digest, &fc_digest_len, &specfiles,
			   &num_specfiles) < 0)
		selabel_no_digest = true;
	else
		selabel_no_digest = false;
}

/*
 * selinux_restorecon_default_handle(3) is called to set the global restorecon
 * handle by a process if the default params are required.
 */
struct selabel_handle *selinux_restorecon_default_handle(void)
{
	struct selabel_handle *sehandle;

	struct selinux_opt fc_opts[] = { { SELABEL_OPT_DIGEST, (char *)1 } };

	sehandle = selabel_open(SELABEL_CTX_FILE, fc_opts, 1);

	if (!sehandle) {
		selinux_log(SELINUX_ERROR,
			    "Error obtaining file context handle: %m\n");
		return NULL;
	}

	selabel_no_digest = false;
	return sehandle;
}

/*
 * selinux_restorecon_set_exclude_list(3) is called to add additional entries
 * to be excluded from labeling checks.
 */
void selinux_restorecon_set_exclude_list(const char **exclude_list)
{
	int i;
	struct stat sb;

	for (i = 0; exclude_list[i]; i++) {
		if (lstat(exclude_list[i], &sb) < 0 && errno != EACCES) {
			selinux_log(
				SELINUX_ERROR,
				"lstat error on exclude path \"%s\", %m - ignoring.\n",
				exclude_list[i]);
			continue;
		}
		if (add_exclude(exclude_list[i], CALLER_EXCLUDED) &&
		    errno == ENOMEM)
			assert(0);
	}
}

/* selinux_restorecon_set_alt_rootpath(3) sets an alternate rootpath. */
int selinux_restorecon_set_alt_rootpath(const char *alt_rootpath)
{
	size_t len;

	/* This should be NULL on first use */
	if (rootpath)
		free(rootpath);

	rootpath = strdup(alt_rootpath);
	if (!rootpath) {
		selinux_log(SELINUX_ERROR, "%s:  Out of memory\n", __func__);
		return -1;
	}

	/* trim trailing /, if present */
	len = strlen(rootpath);
	while (len && (rootpath[len - 1] == '/'))
		rootpath[--len] = '\0';
	rootpathlen = len;

	return 0;
}

/*
 * Open the directory @path for selinux_restorecon_xattr(3) without following
 * a symlink in any component, as selinux_restorecon(3) does for the tree it
 * walks, so that a path replaced since it was examined cannot lead elsewhere.
 * Fails with ENOTDIR if @path is not a directory.
 */
static int open_dir_nofollow(const char *path)
{
	struct stat sb;
	int fd, rdfd, saved_errno;

	fd = safe_open(path, &sb);
	if (fd < 0)
		return -1;

	/* f*xattr(2) cannot be used with O_PATH descriptors. */
	rdfd = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	saved_errno = errno;
	close(fd);
	errno = saved_errno;
	return rdfd;
}

static int restorecon_xattr(const char *pathname, unsigned int xattr_flags,
			    struct dir_xattr ***xattr_list)
{
	bool recurse = (xattr_flags & SELINUX_RESTORECON_XATTR_RECURSE) ? true :
									  false;
	bool delete_nonmatch =
		(xattr_flags &
		 SELINUX_RESTORECON_XATTR_DELETE_NONMATCH_DIGESTS) ?
			true :
			false;
	bool delete_all =
		(xattr_flags & SELINUX_RESTORECON_XATTR_DELETE_ALL_DIGESTS) ?
			true :
			false;

	int rc, fd, fts_flags, saved_errno;
	struct stat sb;
	struct statfs sfsb;
	struct dir_xattr *current, *next;
	FTS *fts;
	FTSENT *ftsent;
	char *paths[2] = { NULL, NULL };

	if (!fc_sehandle)
		return -1;

	/*
	 * The API contract requires the caller to have already freed any
	 * xattr_list returned by a previous call before calling again.
	 * Forget our own head/tail pointers to that now caller-owned memory
	 * here instead of carrying them over: leaving them set would make
	 * the next add_xattr_entry() append a new entry through
	 * dir_xattr_last, which would be dangling once the caller has freed
	 * it, resulting in a use-after-free.
	 */
	dir_xattr_list = NULL;
	dir_xattr_last = NULL;

	/*
	 * As in selinux_restorecon(3), no symlink in pathname is followed, so
	 * that every digest read or removed belongs to the tree it names.
	 */
	fd = safe_open(pathname, &sb);
	if (fd < 0) {
		if (errno == ENOENT)
			return 0;

		if (errno == ELOOP)
			selinux_log(
				SELINUX_ERROR,
				"%s: an intermediate path component is a symbolic link (not followed)\n",
				pathname);
		else
			selinux_log(SELINUX_ERROR, "open(%s) failed: %m\n",
				    pathname);
		return -1;
	}
	close(fd);

	if (!recurse) {
		if (statfs(pathname, &sfsb) == 0) {
			if ((uint32_t)sfsb.f_type == (uint32_t)RAMFS_MAGIC ||
			    sfsb.f_type == TMPFS_MAGIC)
				return 0;
		}

		if (check_excluded(pathname))
			return 0;

		fd = open_dir_nofollow(pathname);
		if (fd < 0) {
			/* Only directories carry a digest. */
			if (errno == ENOENT || errno == ENOTDIR)
				return 0;

			selinux_log(SELINUX_ERROR, "Could not open %s: %m.\n",
				    pathname);
			return -1;
		}

		rc = add_xattr_entry(fd, pathname, delete_nonmatch, delete_all);
		saved_errno = errno;
		close(fd);
		errno = saved_errno;

		if (!rc && dir_xattr_list)
			*xattr_list = &dir_xattr_list;
		else if (rc == -1)
			return rc;

		return 0;
	}

	paths[0] = (char *)pathname;
	fts_flags = FTS_PHYSICAL | FTS_NOCHDIR;

	fts = fts_open(paths, fts_flags, NULL);
	if (!fts) {
		selinux_log(SELINUX_ERROR, "fts error on %s: %m\n", paths[0]);
		return -1;
	}

	while ((ftsent = fts_read(fts)) != NULL) {
		switch (ftsent->fts_info) {
		case FTS_DP:
			continue;
		case FTS_D:
			if (statfs(ftsent->fts_path, &sfsb) == 0) {
				if ((uint32_t)sfsb.f_type ==
					    (uint32_t)RAMFS_MAGIC ||
				    sfsb.f_type == TMPFS_MAGIC)
					continue;
			}
			if (check_excluded(ftsent->fts_path)) {
				fts_set(fts, ftsent, FTS_SKIP);
				continue;
			}

			/*
			 * fts(3) walks by path, and the owner of a directory
			 * can replace it with a symlink after fts has listed
			 * it. Do not touch or descend into anything that
			 * cannot be opened as a directory without following
			 * symlinks.
			 */
			fd = open_dir_nofollow(ftsent->fts_path);
			if (fd < 0) {
				if (errno != ENOENT)
					selinux_log(SELINUX_ERROR,
						    "Could not open %s: %m.\n",
						    ftsent->fts_path);
				fts_set(fts, ftsent, FTS_SKIP);
				continue;
			}

			rc = add_xattr_entry(fd, ftsent->fts_path,
					     delete_nonmatch, delete_all);
			saved_errno = errno;
			close(fd);
			errno = saved_errno;
			if (rc == 1)
				continue;
			else if (rc == -1)
				goto cleanup;
			break;
		default:
			break;
		}
	}

	if (dir_xattr_list)
		*xattr_list = &dir_xattr_list;

	(void)fts_close(fts);
	return 0;

cleanup:
	rc = errno;
	(void)fts_close(fts);
	errno = rc;

	/* Free any used memory */
	current = dir_xattr_list;
	while (current) {
		next = current->next;
		free(current->directory);
		free(current->digest);
		free(current);
		current = next;
	}
	dir_xattr_list = NULL;
	dir_xattr_last = NULL;
	return -1;
}

/* selinux_restorecon_xattr(3)
 * Find RESTORECON_PARTIAL_MATCH_DIGEST entries.
 */
int selinux_restorecon_xattr(const char *pathname, unsigned int xattr_flags,
			     struct dir_xattr ***xattr_list)
{
	int rc;

	ignore_mounts = (xattr_flags & SELINUX_RESTORECON_XATTR_IGNORE_MOUNTS) ?
				true :
				false;
	__selinux_once(fc_once, restorecon_init);

	exclude_list_get();
	rc = restorecon_xattr(pathname, xattr_flags, xattr_list);
	exclude_list_put();
	return rc;
}

long unsigned selinux_restorecon_get_skipped_errors(void)
{
	return skipped_errors;
}

long unsigned selinux_restorecon_get_relabeled_files(void)
{
	return relabeled_files;
}
