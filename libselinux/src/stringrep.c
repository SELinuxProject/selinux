/*
 * String representation support for classes and permissions.
 */
#include <sys/stat.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <unistd.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include "selinux_internal.h"
#include "policy.h"
#include "mapping.h"

#define MAXVECTORS (8 * sizeof(access_vector_t))

struct discover_class_node {
	char *name;
	security_class_t value;
	char **perms;

	struct discover_class_node *next;
};

static pthread_mutex_t discover_class_lock = PTHREAD_MUTEX_INITIALIZER;
static struct discover_class_node *discover_class_cache = NULL;
static struct discover_class_node *discover_class_retired = NULL;

static struct discover_class_node *get_class_cache_entry_name(const char *s)
{
	struct discover_class_node *node = discover_class_cache;

	for (; node != NULL && strcmp(s, node->name) != 0; node = node->next)
		;

	return node;
}

static struct discover_class_node *
get_class_cache_entry_value(security_class_t c)
{
	struct discover_class_node *node = discover_class_cache;

	for (; node != NULL && c != node->value; node = node->next)
		;

	return node;
}

/*
 * Look up the entry that names class value c and its permissions.
 *
 * A class value outlives selinux_flush_class_cache(): avc_has_perm()
 * processes a pending policy load, which flushes the cache, before it
 * audits the check it was called with, and only a lookup by name
 * refills the cache. A value without a current entry is thus one the
 * caller obtained before the flush, so name it from the retired
 * entries, most recently retired first. Do not use this to translate
 * names to values; the values in a retired entry may be outdated.
 *
 * Caller must hold discover_class_lock.
 */
static struct discover_class_node *
get_class_names_entry_value(security_class_t c)
{
	struct discover_class_node *node = get_class_cache_entry_value(c);

	if (node != NULL)
		return node;

	node = discover_class_retired;
	for (; node != NULL && c != node->value; node = node->next)
		;

	return node;
}

/*
 * A policy load builds the directories of all classes anew aside, exchanges
 * the new "class" directory with the one in place, and then removes the old
 * one with all that is below it, name by name. A lookup that goes on below
 * the old directory finds some names and not others, long before the
 * directories that it has open are removed themselves: a class or a
 * permission that the old and the new policy both define can be missing.
 *
 * So what is found, and what is not found, below a "class" directory only
 * counts if that directory was in place all the time. It is, if it is still
 * in place afterwards: one that has been replaced does not come back. The
 * new directory has the inode number of the old one, but the old one is no
 * longer in the root directory of selinuxfs.
 *
 * Returns 1 if class_fd is in place, 0 if it has been replaced, and -1 if
 * that cannot be told.
 */
static int class_dir_in_place(int class_fd, const struct stat *root)
{
	struct stat parent;

	if (fstatat(class_fd, "..", &parent, 0) < 0) {
		/* removed, so not in place */
		return errno == ENOENT ? 0 : -1;
	}

	return parent.st_dev == root->st_dev && parent.st_ino == root->st_ino;
}

/*
 * Read the value and the permissions of the class s into node, all from the
 * "class" directory that is in place when the lookup starts.
 *
 * Returns 0 on success and -1 on failure with errno set: to EINVAL only if
 * the loaded policy does not define the class, and to ESTALE if a policy
 * load has replaced the directory meanwhile, in which case nothing that
 * was read or not found there has a meaning, or has taken away a part of
 * the class that was there.
 */
static int read_class(const char *s, struct discover_class_node *node)
{
	int root_fd, class_fd = -1, fd = -1, ret, saved_errno, rc = -1;
	char path[PATH_MAX];
	char buf[20];
	DIR *dir = NULL;
	struct dirent *dentry;
	struct stat root;

	/*
	 * Names are looked up below these two directories, and nothing is
	 * read from them: that takes search permission, as a lookup by
	 * pathname does, not read permission. A kernel without O_PATH
	 * ignores it; one that has it may not have fstat() for it yet.
	 */
	root_fd = open(selinuxfs_path(), O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (root_fd < 0)
		goto unknown;

	if (fstatat(root_fd, ".", &root, 0) < 0) {
		saved_errno = errno;
		close(root_fd);
		errno = saved_errno;
		goto out;
	}

	class_fd = openat(root_fd, "class", O_PATH | O_DIRECTORY | O_CLOEXEC);
	saved_errno = errno;
	close(root_fd);
	errno = saved_errno;
	if (class_fd < 0)
		goto unknown;

	/* load up class index */
	ret = snprintf(path, sizeof path, "%s/index", s);
	if (ret < 0 || (size_t)ret >= sizeof path) {
		errno = ENAMETOOLONG;
		goto out;
	}

	fd = openat(class_fd, path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		goto unknown;

	memset(buf, 0, sizeof(buf));
	ret = read(fd, buf, sizeof(buf) - 1);
	if (ret < 0)
		goto out;
	close(fd);
	fd = -1;

	if (sscanf(buf, "%hu", &node->value) != 1) {
		errno = EIO;
		goto out;
	}

	/* load up permission indices */
	ret = snprintf(path, sizeof path, "%s/perms", s);
	if (ret < 0 || (size_t)ret >= sizeof path) {
		errno = ENAMETOOLONG;
		goto out;
	}

	fd = openat(class_fd, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		goto vanished;

	dir = fdopendir(fd);
	if (dir == NULL)
		goto out;
	/* closedir() closes it */
	fd = -1;

	for (;;) {
		unsigned int value;
		struct stat m;

		/* NULL with errno unchanged is the end of the directory */
		errno = 0;
		dentry = readdir(dir);
		if (dentry == NULL) {
			/* a short list would make defined permissions unknown */
			if (errno)
				goto out;
			break;
		}

		fd = openat(dirfd(dir), dentry->d_name, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			goto vanished;

		if (fstat(fd, &m) < 0)
			goto out;

		if (m.st_mode & S_IFDIR) {
			close(fd);
			fd = -1;
			continue;
		}

		memset(buf, 0, sizeof(buf));
		ret = read(fd, buf, sizeof(buf) - 1);
		if (ret < 0)
			goto out;
		close(fd);
		fd = -1;

		if (sscanf(buf, "%u", &value) != 1) {
			errno = EIO;
			goto out;
		}

		if (value == 0 || value > MAXVECTORS) {
			errno = EIO;
			goto out;
		}

		node->perms[value - 1] = strdup(dentry->d_name);
		if (node->perms[value - 1] == NULL)
			goto out;
	}

	rc = 0;
	goto out;

vanished:
	/*
	 * The class has an index, and its permissions, or one that was just
	 * listed, are not there: only a policy load takes them away, also one
	 * that leaves the directory in place, as before Linux 5.10.
	 */
	if (errno == ENOENT)
		errno = ESTALE;
	goto out;

unknown:
	/* selinuxfs has no entry: the policy lacks the class */
	if (errno == ENOENT)
		errno = EINVAL;
out:
	saved_errno = errno;
	if (class_fd >= 0) {
		/*
		 * Neither the end of the permissions nor a failure, least of
		 * all a missing entry, means what it says if a policy load has
		 * replaced the directory. Nor if that cannot be ruled out.
		 */
		ret = class_dir_in_place(class_fd, &root);
		if (ret < 0) {
			/* callers take EINVAL for an undefined class */
			saved_errno = errno == EINVAL ? ESTALE : errno;
			rc = -1;
		} else if (ret == 0) {
			saved_errno = ESTALE;
			rc = -1;
		}
		close(class_fd);
	}
	if (dir)
		closedir(dir);
	if (fd >= 0)
		close(fd);
	errno = saved_errno;
	return rc;
}

static struct discover_class_node *discover_class(const char *s)
{
	int saved_errno;
	unsigned int tries = 0;
	const int entry_errno = errno;
	size_t i;

	struct discover_class_node *node;

	/*
	 * On failure errno is EINVAL only if the loaded policy does not
	 * define the class. Any other value means that the lookup itself
	 * failed, and callers must not treat the class as unknown.
	 */
	if (!selinuxfs_path()) {
		errno = EINVAL;
		return NULL;
	}

	if (strchr(s, '/') != NULL) {
		errno = EINVAL;
		return NULL;
	}

	/* allocate a node */
	node = calloc(1, sizeof(struct discover_class_node));
	if (node == NULL)
		return NULL;

	/* allocate array for perms */
	node->perms = calloc(MAXVECTORS, sizeof(char *));
	if (node->perms == NULL)
		goto err;

	/* load up the name */
	node->name = strdup(s);
	if (node->name == NULL)
		goto err;

	/*
	 * Read the class again when a policy load has replaced the classes
	 * during the read. A lookup that keeps being overtaken fails with
	 * ESTALE: it has not found out whether the class is defined.
	 */
	while (read_class(s, node) < 0) {
		if (errno != ESTALE || tries++ == 3)
			goto err;

		for (i = 0; i < MAXVECTORS; i++) {
			free(node->perms[i]);
			node->perms[i] = NULL;
		}
	}

	/* reading the directory clears errno, which a success must not do */
	errno = entry_errno;
	return node;

err:
	/*
	 * Callers tell an undefined class (EINVAL) from a failed lookup by
	 * errno, so keep the cleanup from changing it.
	 */
	saved_errno = errno;
	if (node->perms) {
		for (i = 0; i < MAXVECTORS; i++)
			free(node->perms[i]);
		free(node->perms);
	}
	free(node->name);
	free(node);
	errno = saved_errno;
	return NULL;
}

void selinux_flush_class_cache(void)
{
	struct discover_class_node *head, *tail;

	__pthread_mutex_lock(&discover_class_lock);
	head = discover_class_cache;
	discover_class_cache = NULL;

	/*
	 * Move old list to the retired chain rather than
	 * freeing it; other threads may hold pointers to
	 * class/perm strings within it returned by
	 * security_class_to_string() and
	 * security_av_perm_to_string(). This incurs a small
	 * memory cost but given the infrequency of policy
	 * reloads, it should never be significant. If
	 * required, a new interface could be introduced to
	 * allow the application to safely drain the retired
	 * list when it knows it is safe to do so.
	 */
	if (head) {
		tail = head;
		while (tail->next)
			tail = tail->next;
		tail->next = discover_class_retired;
		discover_class_retired = head;
	}
	__pthread_mutex_unlock(&discover_class_lock);
}

security_class_t string_to_security_class(const char *s)
{
	struct discover_class_node *node, *retry;
	security_class_t value;
	size_t i;

	__pthread_mutex_lock(&discover_class_lock);
	node = get_class_cache_entry_name(s);
	if (node) {
		value = node->value;
		__pthread_mutex_unlock(&discover_class_lock);
		return map_class(value);
	}
	__pthread_mutex_unlock(&discover_class_lock);

	/* Discover outside of lock; reads selinuxfs */
	node = discover_class(s);
	if (node == NULL)
		return 0;
	value = node->value;

	/*
	 * Retry cache lookup with lock held in case
	 * another thread raced with us. If we don't
	 * find it, add the new one; else use
	 * the old one and free the new one.
	 */
	__pthread_mutex_lock(&discover_class_lock);
	retry = get_class_cache_entry_name(s);
	if (!retry) {
		node->next = discover_class_cache;
		discover_class_cache = node;
	} else {
		value = retry->value;
		/*
		 * We can only safely free node here
		 * because it wasn't yet added to the cache.
		 */
		free(node->name);
		for (i = 0; i < MAXVECTORS; i++)
			free(node->perms[i]);
		free(node->perms);
		free(node);
		node = NULL;
	}
	__pthread_mutex_unlock(&discover_class_lock);

	return map_class(value);
}

security_class_t mode_to_security_class(mode_t m)
{
	if (S_ISREG(m))
		return string_to_security_class("file");
	if (S_ISDIR(m))
		return string_to_security_class("dir");
	if (S_ISCHR(m))
		return string_to_security_class("chr_file");
	if (S_ISBLK(m))
		return string_to_security_class("blk_file");
	if (S_ISFIFO(m))
		return string_to_security_class("fifo_file");
	if (S_ISLNK(m))
		return string_to_security_class("lnk_file");
	if (S_ISSOCK(m))
		return string_to_security_class("sock_file");

	errno = EINVAL;
	return 0;
}

access_vector_t string_to_av_perm(security_class_t tclass, const char *s)
{
	struct discover_class_node *node;
	security_class_t kclass = unmap_class(tclass);

	__pthread_mutex_lock(&discover_class_lock);
	node = get_class_cache_entry_value(kclass);
	if (node != NULL) {
		size_t i;
		for (i = 0; i < MAXVECTORS && node->perms[i] != NULL; i++)
			if (strcmp(node->perms[i], s) == 0) {
				__pthread_mutex_unlock(&discover_class_lock);
				return map_perm(tclass, UINT32_C(1) << i);
			}
	}
	__pthread_mutex_unlock(&discover_class_lock);

	errno = EINVAL;
	return 0;
}

/*
 * Translate a class name and one of its permission names using a
 * single class cache entry. Separate string_to_security_class() and
 * string_to_av_perm() calls drop discover_class_lock in between; if
 * another thread flushes the cache for a policy reload at that point,
 * string_to_av_perm() cannot rediscover the class from its value and
 * reports a permission that the policy defines as unknown.
 *
 * *tclass is 0 if the class is unknown and *av is 0 if the class or
 * the permission is unknown, with errno set.
 */
void selinux_string_to_class_perm(const char *class, const char *perm,
				  security_class_t *tclass, access_vector_t *av)
{
	struct discover_class_node *node;
	security_class_t kclass;
	access_vector_t kperm = 0;
	size_t i;

	*av = 0;

	for (;;) {
		/* Discovers the class if it is not in the cache */
		*tclass = string_to_security_class(class);
		if (*tclass == 0)
			return;

		__pthread_mutex_lock(&discover_class_lock);
		node = get_class_cache_entry_name(class);
		if (node != NULL)
			break;
		/* Flushed since it was discovered; discover it again */
		__pthread_mutex_unlock(&discover_class_lock);
	}

	kclass = node->value;
	for (i = 0; i < MAXVECTORS && node->perms[i] != NULL; i++)
		if (strcmp(node->perms[i], perm) == 0) {
			kperm = UINT32_C(1) << i;
			break;
		}
	__pthread_mutex_unlock(&discover_class_lock);

	/* The class may have been rediscovered with another value */
	*tclass = map_class(kclass);
	if (*tclass == 0)
		return;

	if (kperm == 0) {
		errno = EINVAL;
		return;
	}

	*av = map_perm(*tclass, kperm);
}

const char *security_class_to_string(security_class_t tclass)
{
	struct discover_class_node *node;
	const char *name;

	tclass = unmap_class(tclass);

	__pthread_mutex_lock(&discover_class_lock);
	node = get_class_names_entry_value(tclass);
	name = node ? node->name : NULL;
	__pthread_mutex_unlock(&discover_class_lock);

	return name;
}

const char *security_av_perm_to_string(security_class_t tclass,
				       access_vector_t av)
{
	struct discover_class_node *node;
	size_t i;
	const char *name;

	av = unmap_perm(tclass, av);
	tclass = unmap_class(tclass);

	__pthread_mutex_lock(&discover_class_lock);
	node = get_class_names_entry_value(tclass);
	if (av && node)
		for (i = 0; i < MAXVECTORS; i++)
			if ((UINT32_C(1) << i) & av) {
				name = node->perms[i];
				__pthread_mutex_unlock(&discover_class_lock);
				return name;
			}

	__pthread_mutex_unlock(&discover_class_lock);
	return NULL;
}

int security_av_string(security_class_t tclass, access_vector_t av, char **res)
{
	unsigned int i;
	size_t len = 5;
	access_vector_t tmp = av;
	int rc = 0;
	const char *perm[MAXVECTORS] = { NULL };
	char *ptr;

	/* first pass computes the required length */
	for (i = 0; tmp; tmp >>= 1, i++) {
		if (tmp & 1) {
			perm[i] = security_av_perm_to_string(
				tclass, av & (UINT32_C(1) << i));
			if (perm[i])
				len += strlen(perm[i]) + 1;
		}
	}

	*res = malloc(len);
	if (!*res) {
		rc = -1;
		goto out;
	}

	/* second pass constructs the string */
	tmp = av;
	ptr = *res;

	if (!av) {
		sprintf(ptr, "null");
		goto out;
	}

	ptr += sprintf(ptr, "{ ");
	for (i = 0; tmp; tmp >>= 1, i++) {
		if ((tmp & 1) && perm[i])
			ptr += sprintf(ptr, "%s ", perm[i]);
	}
	sprintf(ptr, "}");
out:
	return rc;
}

void print_access_vector(security_class_t tclass, access_vector_t av)
{
	const char *permstr;
	access_vector_t bit = 1;

	if (av == 0) {
		printf(" null");
		return;
	}

	printf(" {");

	for (;;) {
		if (av & bit) {
			permstr = security_av_perm_to_string(tclass, bit);
			if (!permstr)
				break;
			printf(" %s", permstr);
			av &= ~bit;
			if (!av)
				break;
		}
		bit <<= 1;
	}

	if (av)
		printf(" 0x%x", av);
	printf(" }");
}
