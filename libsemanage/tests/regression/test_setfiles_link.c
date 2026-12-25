/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>
#include "handle.h"
#include "semanage_store.h"

#define STORE_CONTEXT "system_u:object_r:semanage_store_t:s0"
#define MOVED_CONTEXT "system_u:object_r:moved_store_t:s0"

/*
 * The xattr calls of libselinux end up in the functions below. Every
 * file looks unlabeled, and instead of writing a label to a file the
 * most recent one is remembered here along with the inode it was for.
 */
static ino_t labeled;
static char label[sizeof(STORE_CONTEXT) + sizeof(MOVED_CONTEXT)];

ssize_t getxattr(const char *path, const char *name, void *value, size_t size)
{
	(void)path;
	(void)name;
	(void)value;
	(void)size;
	errno = ENODATA;
	return -1;
}

ssize_t lgetxattr(const char *path, const char *name, void *value, size_t size)
{
	return getxattr(path, name, value, size);
}

static int keep_label(const struct stat *sb, const void *context, size_t size)
{
	assert(size <= sizeof(label));
	memcpy(label, context, size);
	labeled = sb->st_ino;
	return 0;
}

int setxattr(const char *path, const char *name, const void *context,
	     size_t size, int flags)
{
	struct stat sb;

	(void)name;
	(void)flags;
	assert(stat(path, &sb) == 0);
	return keep_label(&sb, context, size);
}

int lsetxattr(const char *path, const char *name, const void *context,
	      size_t size, int flags)
{
	struct stat sb;

	(void)name;
	(void)flags;
	assert(lstat(path, &sb) == 0);
	return keep_label(&sb, context, size);
}

/* The last label set was @context, and it was set on @path. */
static void check_labeled(const char *path, const char *context)
{
	struct stat sb;

	assert(lstat(path, &sb) == 0);
	assert(labeled == sb.st_ino && !strcmp(label, context));
	labeled = 0;
}

int main(void)
{
	char tmp[] = "/tmp/semanage-setfiles-link-XXXXXX";
	char root[PATH_MAX];
	char fc[PATH_MAX], store[PATH_MAX], moved[PATH_MAX], path[PATH_MAX];
	struct selinux_opt option = { SELABEL_OPT_PATH, fc };
	struct selabel_handle *handle;
	unsigned int setup = SELINUX_RESTORECON_IGNORE_MOUNTS |
			     SELINUX_RESTORECON_IGNORE_NOENTRY;
	semanage_handle_t sh = { 0 };
	FILE *fp;

	assert(mkdtemp(tmp) && realpath(tmp, root));
	assert(snprintf(fc, sizeof(fc), "%s/file_contexts", root) > 0);
	assert(snprintf(store, sizeof(store), "%s/store", root) > 0);
	assert(snprintf(moved, sizeof(moved), "%s/moved", root) > 0);

	/* The configured name of the store, and where it is moved to. */
	fp = fopen(fc, "w");
	assert(fp);
	assert(fprintf(fp, "%s(/.*)?\t%s\n", store, STORE_CONTEXT) > 0);
	assert(fprintf(fp, "%s(/.*)?\t%s\n", moved, MOVED_CONTEXT) > 0);
	assert(fclose(fp) == 0);
	handle = selabel_open(SELABEL_CTX_FILE, &option, 1);
	assert(handle);
	selinux_restorecon_set_sehandle(handle);
	/* First call: libselinux initializes with no mounts to exclude. */
	assert(selinux_restorecon(store, setup) == 0);

	/* Control: the store is a plain directory. */
	assert(semanage_mkdir(&sh, store) == 0);
	check_labeled(store, STORE_CONTEXT);
	assert(snprintf(path, sizeof(path), "%s/active", store) > 0);
	assert(semanage_mkdir(&sh, path) == 0);
	check_labeled(path, STORE_CONTEXT);
	assert(rmdir(path) == 0);

	/*
	 * Now the store is a symbolic link to where the directory went. Its
	 * files are labeled, with the labels of the place where they are, as
	 * restorecon labels them.
	 */
	assert(rename(store, moved) == 0);
	assert(symlink("moved", store) == 0);
	assert(semanage_mkdir(&sh, path) == 0);
	check_labeled(path, MOVED_CONTEXT);
	assert(snprintf(path, sizeof(path), "%s/active/commit_num", store) > 0);
	assert(semanage_copy_file(&sh, fc, path, 0600, false) == 0);
	check_labeled(path, MOVED_CONTEXT);

	selinux_restorecon_set_sehandle(NULL);
	assert(unlink(path) == 0 && unlink(fc) == 0 && unlink(store) == 0);
	assert(snprintf(path, sizeof(path), "%s/active", moved) > 0);
	assert(rmdir(path) == 0 && rmdir(moved) == 0 && rmdir(root) == 0);
	printf("Relabeling in a policy store that is a link: passed.\n");
	return 0;
}
