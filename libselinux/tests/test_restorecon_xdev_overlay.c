/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/restorecon.h>

#ifdef STATX_ATTR_MOUNT_ROOT

/*
 * The tree below poses as an overlayfs mount without xino whose layers are
 * on different file systems: directories report the device number of the
 * mount, every other file the one of its layer, and inode numbers of
 * different layers may be equal.
 */
enum { ROOT, ETC, UPPER, LOWER, BOUND, SUBVOL, INNER, PLAIN, NODES };

static struct node {
	const char *name;
	bool is_dir;
	dev_t dev_xor; /* reported st_dev differs from the one of the root */
	ino_t fake_ino; /* reported st_ino unless 0 */
	bool mount_root; /* a file bind mounted from another file system */
	dev_t dev;
	ino_t ino;
	unsigned int labels;
} nodes[NODES] = {
	[ROOT] = { .name = "", .is_dir = true },
	[ETC] = { .name = "/etc", .is_dir = true },
	[UPPER] = { .name = "/etc/upper", .dev_xor = 1, .fake_ino = 42 },
	[LOWER] = { .name = "/etc/lower", .dev_xor = 2, .fake_ino = 42 },
	[BOUND] = { .name = "/etc/bound", .dev_xor = 3, .mount_root = true },
	/* Another device number without a mount, like a btrfs subvolume. */
	[SUBVOL] = { .name = "/subvol", .is_dir = true, .dev_xor = 4 },
	[INNER] = { .name = "/subvol/inner" },
	[PLAIN] = { .name = "/plain" },
};

enum statx_mode { STATX_REPORTS, STATX_NO_ATTRIBUTE, STATX_FAILS };
static enum statx_mode statx_mode;

static struct node *find_node(dev_t dev, ino_t ino)
{
	for (int n = 0; n < NODES; n++)
		if (nodes[n].dev == dev && nodes[n].ino == ino)
			return &nodes[n];
	return NULL;
}

#define WRAP_STAT(name, type)                                            \
	int __real_##name(int fd, struct type *sb);                      \
	int __wrap_##name(int fd, struct type *sb);                      \
	int __wrap_##name(int fd, struct type *sb)                       \
	{                                                                \
		int rc = __real_##name(fd, sb);                          \
		struct node *node;                                       \
		if (!rc && (node = find_node(sb->st_dev, sb->st_ino))) { \
			sb->st_dev = nodes[ROOT].dev ^ node->dev_xor;    \
			if (node->fake_ino)                              \
				sb->st_ino = node->fake_ino;             \
		}                                                        \
		return rc;                                               \
	}
WRAP_STAT(fstat, stat)
WRAP_STAT(fstat64, stat64)

/* Only the mount root attribute is filled in, or not, as a kernel would. */
int __wrap_statx(int fd, const char *path, int flags, unsigned int mask,
		 struct statx *stx);
int __wrap_statx(int fd, const char *path, int flags, unsigned int mask,
		 struct statx *stx)
{
	struct stat sb;
	struct node *node;
	(void)mask;
	assert(!strcmp(path, "") && (flags & AT_EMPTY_PATH));
	assert(__real_fstat(fd, &sb) == 0);
	node = find_node(sb.st_dev, sb.st_ino);
	assert(node);
	if (statx_mode == STATX_FAILS) {
		errno = ENOSYS;
		return -1;
	}
	memset(stx, 0, sizeof(*stx));
	if (statx_mode == STATX_REPORTS) {
		stx->stx_attributes_mask = STATX_ATTR_MOUNT_ROOT;
		if (node->mount_root)
			stx->stx_attributes = STATX_ATTR_MOUNT_ROOT;
	}
	return 0;
}

int __wrap_getfilecon_raw(const char *path, char **context);
int __wrap_lgetfilecon_raw(const char *path, char **context);

int __wrap_getfilecon_raw(const char *path, char **context)
{
	struct stat sb;
	struct node *node;
	assert(stat(path, &sb) == 0);
	node = find_node(sb.st_dev, sb.st_ino);
	assert(node);
	__atomic_add_fetch(&node->labels, 1, __ATOMIC_RELAXED);
	*context = NULL;
	errno = ENODATA;
	return -1;
}

int __wrap_lgetfilecon_raw(const char *path, char **context)
{
	return __wrap_getfilecon_raw(path, context);
}

static void run_case(bool xdev, enum statx_mode mode, bool assoc,
		     size_t threads)
{
	char root[] = "/tmp/restorecon-xdev-overlay-XXXXXX";
	char path[NODES][256], fc[256];
	struct stat sb;
	alarm(15);
	assert(mkdtemp(root));
	assert(snprintf(fc, sizeof(fc), "%s.fc", root) > 0);
	for (int n = 0; n < NODES; n++) {
		assert(snprintf(path[n], sizeof(path[n]), "%s%s", root,
				nodes[n].name) > 0);
		if (n != ROOT && nodes[n].is_dir) {
			assert(mkdir(path[n], 0700) == 0);
		} else if (n != ROOT) {
			int fd = open(path[n], O_CREAT | O_EXCL | O_WRONLY,
				      0600);
			assert(fd >= 0 && close(fd) == 0);
		}
		assert(stat(path[n], &sb) == 0);
		nodes[n].dev = sb.st_dev;
		nodes[n].ino = sb.st_ino;
	}
	statx_mode = mode;
	FILE *fp = fopen(fc, "w");
	assert(fp);
	assert(fprintf(fp, "%s(/.*)? system_u:object_r:test_t:s0\n", root) > 0);
	assert(fclose(fp) == 0);
	struct selinux_opt option = { SELABEL_OPT_PATH, fc };
	struct selabel_handle *handle =
		selabel_open(SELABEL_CTX_FILE, &option, 1);
	assert(handle);
	selinux_restorecon_set_sehandle(handle);
	unsigned int flags = SELINUX_RESTORECON_RECURSE |
			     SELINUX_RESTORECON_IGNORE_MOUNTS |
			     SELINUX_RESTORECON_NOCHANGE |
			     SELINUX_RESTORECON_SET_SPECFILE_CTX;
	if (xdev)
		flags |= SELINUX_RESTORECON_XDEV;
	if (assoc)
		flags |= SELINUX_RESTORECON_ADD_ASSOC;
	assert(selinux_restorecon_parallel(root, flags, threads) == 0);
	assert(selinux_restorecon_get_skipped_errors() == 0);
	/*
	 * Files of either layer belong to the mount the walk started on.
	 * Where the kernel cannot tell, they are skipped as before.
	 */
	unsigned int layer = !xdev || mode == STATX_REPORTS ? 1 : 0;
	/* Other file systems are still left alone. */
	unsigned int other = xdev ? 0 : 1;
	assert(nodes[ROOT].labels == 1 && nodes[ETC].labels == 1);
	assert(nodes[PLAIN].labels == 1);
	assert(nodes[UPPER].labels == layer && nodes[LOWER].labels == layer);
	assert(nodes[BOUND].labels == other);
	assert(nodes[SUBVOL].labels == other && nodes[INNER].labels == other);
	for (int n = NODES - 1; n > ROOT; n--) {
		if (nodes[n].is_dir)
			assert(rmdir(path[n]) == 0);
		else
			assert(unlink(path[n]) == 0);
	}
	assert(rmdir(root) == 0 && unlink(fc) == 0);
	selinux_restorecon_set_sehandle(NULL);
}

int main(void)
{
	const size_t threads[] = { 1, 2, 8 };
	unsigned int cases = 0;
	for (int xdev = 0; xdev < 2; xdev++)
		for (int mode = STATX_REPORTS; mode <= STATX_FAILS; mode++)
			for (int assoc = 0; assoc < 2; assoc++)
				for (size_t t = 0; t < 3; t++) {
					pid_t pid = fork();
					int status;
					assert(pid >= 0);
					if (!pid) {
						run_case(xdev, mode, assoc,
							 threads[t]);
						_exit(0);
					}
					assert(waitpid(pid, &status, 0) == pid);
					assert(WIFEXITED(status) &&
					       WEXITSTATUS(status) == 0);
					cases++;
				}
	printf("Restorecon XDEV overlay: %u cases passed.\n", cases);
	return 0;
}

#else

int main(void)
{
	printf("Restorecon XDEV overlay: skipped, no STATX_ATTR_MOUNT_ROOT.\n");
	return 0;
}

#endif
