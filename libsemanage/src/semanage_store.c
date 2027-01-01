/* Authors: Karl MacMillan <kmacmillan@tresys.com>
 *	    Joshua Brindle <jbrindle@tresys.com>
 *	    Jason Tang <jtang@tresys.com>
 *          Christopher Ashworth <cashworth@tresys.com>
 *          Chris PeBenito <cpebenito@tresys.com>
 *	    Caleb Case <ccase@tresys.com>
 *
 * Copyright (C) 2004-2006,2009 Tresys Technology, LLC
 * Copyright (C) 2005 Red Hat, Inc.
 *
 *  This library is free software; you can redistribute it and/or
 *  modify it under the terms of the GNU Lesser General Public
 *  License as published by the Free Software Foundation; either
 *  version 2.1 of the License, or (at your option) any later version.
 *
 *  This library is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 *  Lesser General Public License for more details.
 *
 *  You should have received a copy of the GNU Lesser General Public
 *  License along with this library; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
 */

/* This file contains semanage routines that manipulate the files on a
 * local module store.	Sandbox routines, used by both source and
 * direct connections, are here as well.
 */

struct dbase_policydb;
typedef struct dbase_policydb dbase_t;
#define DBASE_DEFINED

#include "semanage_store.h"
#include "database_policydb.h"
#include "handle.h"

#include <selinux/restorecon.h>
#include <selinux/selinux.h>
#include <sepol/policydb.h>
#include <sepol/module.h>

#include <assert.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <limits.h>
#include <libgen.h>

#include "debug.h"
#include "utilities.h"
#include "compressed_file.h"

#define SEMANAGE_CONF_FILE "semanage.conf"
/* relative path names to enum semanage_paths to special files and
 * directories for the module store */

enum semanage_file_defs {
	SEMANAGE_ROOT,
	SEMANAGE_TRANS_LOCK,
	SEMANAGE_READ_LOCK,
	SEMANAGE_NUM_FILES
};

static char *semanage_paths[SEMANAGE_NUM_STORES][SEMANAGE_STORE_NUM_PATHS];
static char *semanage_files[SEMANAGE_NUM_FILES] = { NULL };

static char *(*semanage_ro_active_paths)[SEMANAGE_STORE_NUM_PATHS];
static unsigned int *semanage_ro_order;
static unsigned int semanage_n_ro_roots;
static bool recheck_ro_roots;
static int semanage_paths_initialized = 0;

/* These are paths relative to the bottom of the module store */
static const char *const semanage_relative_files[SEMANAGE_NUM_FILES] = {
	"", "/semanage.trans.LOCK", "/semanage.read.LOCK"
};

static const char *const semanage_store_paths[SEMANAGE_NUM_STORES] = {
	"/active", "/previous", "/tmp"
};

/* relative path names to enum sandbox_paths for special files within
 * a sandbox */
static const char *const semanage_sandbox_paths[SEMANAGE_STORE_NUM_PATHS] = {
	"",
	"/modules",
	"/policy.linked",
	"/homedir_template",
	"/file_contexts.template",
	"/commit_num",
	"/pkeys.local",
	"/ibendports.local",
	"/ports.local",
	"/interfaces.local",
	"/nodes.local",
	"/booleans.local",
	"/seusers.local",
	"/seusers.linked",
	"/users.local",
	"/users_extra.local",
	"/users_extra.linked",
	"/users_extra",
	"/disable_dontaudit",
	"/preserve_tunables",
	"/modules/disabled",
	"/modules_checksum",
	"/policy.kern",
	"/file_contexts.local",
	"/file_contexts.homedirs",
	"/file_contexts",
	"/seusers"
};

static char const *const semanage_final_prefix[SEMANAGE_FINAL_NUM] = {
	"/final",
	"",
};

static char *semanage_final[SEMANAGE_FINAL_NUM] = { NULL };
static char *semanage_final_suffix[SEMANAGE_FINAL_PATH_NUM] = { NULL };
static char *semanage_final_paths[SEMANAGE_FINAL_NUM]
				 [SEMANAGE_FINAL_PATH_NUM] = { { NULL } };

/* A node used in a linked list of file contexts; used for sorting.
 */
typedef struct semanage_file_context_node {
	char *path;
	char *file_type;
	char *context;
	size_t path_len;
	size_t effective_len;
	size_t type_len;
	size_t context_len;
	int meta; /* position of first meta char in path, -1 if none */
	struct semanage_file_context_node *next;
} semanage_file_context_node_t;

/* A node used in a linked list of buckets that contain
 *  semanage_file_context_node lists.  Used for sorting.
 */
typedef struct semanage_file_context_bucket {
	semanage_file_context_node_t *data;
	struct semanage_file_context_bucket *next;
} semanage_file_context_bucket_t;

/* A node used in a linked list of netfilter rules.
 */
typedef struct semanage_netfilter_context_node {
	char *rule;
	size_t rule_len;
	struct semanage_netfilter_context_node *next;
} semanage_netfilter_context_node_t;

/* Initialize the paths to config file, lock files and store root.
 */
static int semanage_init_paths(const char *root)
{
	int i;

	if (!root)
		return -1;

	for (i = 0; i < SEMANAGE_NUM_FILES; i++) {
		if (asprintf(&semanage_files[i], "%s%s", root,
			     semanage_relative_files[i]) < 0) {
			semanage_files[i] = NULL;
			return -1;
		}
	}

	return 0;
}

/* This initializes the paths inside the stores, this is only necessary
 * when directly accessing the store
 */
static int semanage_init_store_paths(const char *root)
{
	int i, j;

	if (!root)
		return -1;

	for (i = 0; i < SEMANAGE_NUM_STORES; i++) {
		for (j = 0; j < SEMANAGE_STORE_NUM_PATHS; j++) {
			if (asprintf(&semanage_paths[i][j], "%s%s%s", root,
				     semanage_store_paths[i],
				     semanage_sandbox_paths[j]) < 0) {
				semanage_paths[i][j] = NULL;
				return -1;
			}
		}
	}

	return 0;
}

static int semanage_init_ro_store_paths(semanage_handle_t *sh)
{
	unsigned int i, j, k = 0, n = sh->conf->n_ro_store_roots;
	struct stat sb, store_sb;
	char *store;

	if (n == 0)
		return 0;

	semanage_ro_active_paths = calloc(n, sizeof(*semanage_ro_active_paths));
	if (!semanage_ro_active_paths)
		return -1;
	semanage_ro_order = calloc(n, sizeof(*semanage_ro_order));
	if (!semanage_ro_order)
		goto err;
	recheck_ro_roots = stat(semanage_files[SEMANAGE_ROOT], &store_sb) < 0;

	for (i = 0; i < n; i++) {
		if (asprintf(&store, "%s%s/%s", semanage_root(),
			     sh->conf->ro_store_root_paths[i],
			     sh->conf->store_path) < 0)
			goto err;

		/*
		 * The writable store is not a fallback for itself, e.g. when
		 * the store that ro-store-root names is the one being
		 * maintained (semodule -S): its ACTIVE tree would show
		 * through what a transaction removed from the sandbox.
		 * Compare by name and, for another spelling of the same
		 * directory (trailing slash, symlink), by identity.
		 */
		if (strcmp(store, semanage_files[SEMANAGE_ROOT]) == 0 ||
		    (!recheck_ro_roots && stat(store, &sb) == 0 &&
		     sb.st_dev == store_sb.st_dev &&
		     sb.st_ino == store_sb.st_ino)) {
			free(store);
			continue;
		}

		for (j = 0; j < SEMANAGE_STORE_NUM_PATHS; j++) {
			char *path;
			if (asprintf(&path, "%s%s%s", store,
				     semanage_store_paths[SEMANAGE_ACTIVE],
				     semanage_sandbox_paths[j]) < 0) {
				free(store);
				goto err;
			}
			semanage_ro_active_paths[k][j] = path;
		}
		free(store);
		semanage_ro_order[k] = k;
		k++;
	}
	semanage_n_ro_roots = k;
	return 0;

err:
	for (i = 0; i < n; i++)
		for (j = 0; j < SEMANAGE_STORE_NUM_PATHS; j++)
			free(semanage_ro_active_paths[i][j]);
	free(semanage_ro_active_paths);
	semanage_ro_active_paths = NULL;
	free(semanage_ro_order);
	semanage_ro_order = NULL;
	return -1;
}

static int semanage_init_final(semanage_handle_t *sh, const char *prefix)
{
	assert(sh);
	assert(prefix);

	int status = 0;
	const char *store_path = sh->conf->store_path;

	/* SEMANAGE_FINAL_TMP */
	if (asprintf(&semanage_final[SEMANAGE_FINAL_TMP], "%s%s%s/%s",
		     semanage_root(), prefix,
		     semanage_final_prefix[SEMANAGE_FINAL_TMP],
		     store_path) < 0) {
		semanage_final[SEMANAGE_FINAL_TMP] = NULL;
		status = -1;
		goto cleanup;
	}

	/* SEMANAGE_FINAL_SELINUX */
	if (asprintf(&semanage_final[SEMANAGE_FINAL_SELINUX], "%s%s%s%s",
		     semanage_root(), selinux_path(),
		     semanage_final_prefix[SEMANAGE_FINAL_SELINUX],
		     store_path) < 0) {
		semanage_final[SEMANAGE_FINAL_SELINUX] = NULL;
		status = -1;
		goto cleanup;
	}

cleanup:
	if (status != 0) {
		int i;
		for (i = 0; i < SEMANAGE_FINAL_NUM; i++) {
			free(semanage_final[i]);
			semanage_final[i] = NULL;
		}
	}

	return status;
}

static int semanage_init_final_suffix(semanage_handle_t *sh)
{
	int ret = 0;
	int status = 0;
	char path[PATH_MAX];
	size_t offset = strlen(selinux_policy_root());

	semanage_final_suffix[SEMANAGE_FINAL_TOPLEVEL] = strdup("");
	if (semanage_final_suffix[SEMANAGE_FINAL_TOPLEVEL] == NULL) {
		ERR(sh, "Unable to allocate space for policy top level path.");
		status = -1;
		goto cleanup;
	}

	semanage_final_suffix[SEMANAGE_FC] =
		strdup(selinux_file_context_path() + offset);
	if (semanage_final_suffix[SEMANAGE_FC] == NULL) {
		ERR(sh, "Unable to allocate space for file context path.");
		status = -1;
		goto cleanup;
	}

	if (asprintf(&semanage_final_suffix[SEMANAGE_FC_BIN], "%s.bin",
		     semanage_final_suffix[SEMANAGE_FC]) < 0) {
		ERR(sh, "Unable to allocate space for file context path.");
		status = -1;
		goto cleanup;
	}

	semanage_final_suffix[SEMANAGE_FC_HOMEDIRS] =
		strdup(selinux_file_context_homedir_path() + offset);
	if (semanage_final_suffix[SEMANAGE_FC_HOMEDIRS] == NULL) {
		ERR(sh,
		    "Unable to allocate space for file context home directory path.");
		status = -1;
		goto cleanup;
	}

	if (asprintf(&semanage_final_suffix[SEMANAGE_FC_HOMEDIRS_BIN], "%s.bin",
		     semanage_final_suffix[SEMANAGE_FC_HOMEDIRS]) < 0) {
		ERR(sh,
		    "Unable to allocate space for file context home directory path.");
		status = -1;
		goto cleanup;
	}

	semanage_final_suffix[SEMANAGE_FC_LOCAL] =
		strdup(selinux_file_context_local_path() + offset);
	if (semanage_final_suffix[SEMANAGE_FC_LOCAL] == NULL) {
		ERR(sh,
		    "Unable to allocate space for local file context path.");
		status = -1;
		goto cleanup;
	}

	if (asprintf(&semanage_final_suffix[SEMANAGE_FC_LOCAL_BIN], "%s.bin",
		     semanage_final_suffix[SEMANAGE_FC_LOCAL]) < 0) {
		ERR(sh,
		    "Unable to allocate space for local file context path.");
		status = -1;
		goto cleanup;
	}

	semanage_final_suffix[SEMANAGE_FC_SUBS] =
		strdup(selinux_file_context_subs_path() + offset);
	if (semanage_final_suffix[SEMANAGE_FC_SUBS] == NULL) {
		ERR(sh,
		    "Unable to allocate space for file context substitutions path.");
		status = -1;
		goto cleanup;
	}

	semanage_final_suffix[SEMANAGE_NC] =
		strdup(selinux_netfilter_context_path() + offset);
	if (semanage_final_suffix[SEMANAGE_NC] == NULL) {
		ERR(sh, "Unable to allocate space for netfilter context path.");
		status = -1;
		goto cleanup;
	}

	semanage_final_suffix[SEMANAGE_SEUSERS] =
		strdup(selinux_usersconf_path() + offset);
	if (semanage_final_suffix[SEMANAGE_SEUSERS] == NULL) {
		ERR(sh, "Unable to allocate space for userconf path.");
		status = -1;
		goto cleanup;
	}

	ret = snprintf(path, sizeof(path), "%s.%d",
		       selinux_binary_policy_path() + offset,
		       sh->conf->policyvers);
	if (ret < 0 || ret >= (int)sizeof(path)) {
		ERR(sh, "Unable to compose policy binary path.");
		status = -1;
		goto cleanup;
	}

	semanage_final_suffix[SEMANAGE_KERNEL] = strdup(path);
	if (semanage_final_suffix[SEMANAGE_KERNEL] == NULL) {
		ERR(sh, "Unable to allocate space for policy binary path.");
		status = -1;
		goto cleanup;
	}

cleanup:
	if (status != 0) {
		int i;
		for (i = 0; i < SEMANAGE_FINAL_PATH_NUM; i++) {
			free(semanage_final_suffix[i]);
			semanage_final_suffix[i] = NULL;
		}
	}

	return status;
}

/* Initialize final paths. */
static int semanage_init_final_paths(semanage_handle_t *sh)
{
	int status = 0;
	int i, j;

	for (i = 0; i < SEMANAGE_FINAL_NUM; i++) {
		for (j = 0; j < SEMANAGE_FINAL_PATH_NUM; j++) {
			if (asprintf(&semanage_final_paths[i][j], "%s%s",
				     semanage_final[i],
				     semanage_final_suffix[j]) < 0) {
				semanage_final_paths[i][j] = NULL;
				ERR(sh,
				    "Unable to allocate space for policy final path.");
				status = -1;
				goto cleanup;
			}
		}
	}

cleanup:
	if (status != 0) {
		for (i = 0; i < SEMANAGE_FINAL_NUM; i++) {
			for (j = 0; j < SEMANAGE_FINAL_PATH_NUM; j++) {
				free(semanage_final_paths[i][j]);
				semanage_final_paths[i][j] = NULL;
			}
		}
	}

	return status;
}

/* THIS MUST BE THE FIRST FUNCTION CALLED IN THIS LIBRARY.  If the
 * library has not been initialized yet then call the functions that
 * initialize the path variables.  This function does nothing if it
 * was previously called and that call was successful.  Return 0 on
 * success, -1 on error.
 *
 * Note that this function is NOT thread-safe.
 */
int semanage_check_init(semanage_handle_t *sh, const char *prefix)
{
	int rc;
	if (semanage_paths_initialized == 0) {
		char root[PATH_MAX];

		rc = snprintf(root, sizeof(root), "%s%s/%s", semanage_root(),
			      prefix, sh->conf->store_path);
		if (rc < 0 || rc >= (int)sizeof(root))
			return -1;

		rc = semanage_init_paths(root);
		if (rc)
			return rc;

		rc = semanage_init_store_paths(root);
		if (rc)
			return rc;

		rc = semanage_init_ro_store_paths(sh);
		if (rc)
			return rc;

		rc = semanage_init_final(sh, prefix);
		if (rc)
			return rc;

		rc = semanage_init_final_suffix(sh);
		if (rc)
			return rc;

		rc = semanage_init_final_paths(sh);
		if (rc)
			return rc;

		semanage_paths_initialized = 1;
	}
	return 0;
}

/* Given a definition number, return a file name from the paths array */
const char *semanage_fname(enum semanage_sandbox_defs file_enum)
{
	return semanage_sandbox_paths[file_enum];
}

/* Given a store location (active/previous/tmp) and a definition
 * number, return a fully-qualified path to that file or directory.
 * The caller must not alter the string returned (and hence why this
 * function return type is const).
 *
 * This function shall never return a NULL, assuming that
 * semanage_check_init() was previously called.
 */
const char *semanage_path(enum semanage_store_defs store,
			  enum semanage_sandbox_defs path_name)
{
	assert(semanage_paths[store][path_name]);
	return semanage_paths[store][path_name];
}

/* Number of read-only fallback store roots. */
unsigned int semanage_ro_root_count(void)
{
	return semanage_n_ro_roots;
}

/*
 * ACTIVE path in the @idx-th read-only fallback root (0-based).
 * Returns NULL if no such root; the caller must not alter the string.
 */
const char *semanage_ro_active_path(unsigned int idx,
				    enum semanage_sandbox_defs file)
{
	if (idx >= semanage_n_ro_roots)
		return NULL;
	return semanage_ro_active_paths[semanage_ro_order[idx]][file];
}

/*
 * The @idx-th path (0-based) at which to look for a binary policy, in order
 * of precedence: the sandbox in a transaction, ACTIVE, and ACTIVE in each
 * read-only fallback root. Go on to the next one only if this one does not
 * exist (ENOENT): any other error must not select the policy of another store.
 * Returns NULL if there are no more.
 */
const char *semanage_policydb_path(int in_transaction,
				   enum semanage_sandbox_defs file,
				   unsigned int idx)
{
	if (in_transaction) {
		if (idx == 0)
			return semanage_path(SEMANAGE_TMP, file);
		/* Without fallback roots the sandbox is complete. */
		if (semanage_n_ro_roots == 0)
			return NULL;
		idx--;
	}
	if (idx == 0)
		return semanage_path(SEMANAGE_ACTIVE, file);
	return semanage_ro_active_path(idx - 1, file);
}

/*
 * First-existing of the writable ACTIVE path and each RO ACTIVE path,
 * for read-side lookups. TMP also falls back for local record files and
 * for file_contexts.homedirs, which a commit without genhomedircon does
 * not write. For the other record files that a commit generates, TMP
 * falls back as long as it has no kernel policy: the records are then
 * those of the read-only policy that semanage_policydb_path() selects.
 * Other generated policy files and PREVIOUS never fall back. An existing
 * empty writable file shadows the read-only file, including after
 * deleting the last local record.
 */
const char *semanage_path_read(enum semanage_store_defs store,
			       enum semanage_sandbox_defs file)
{
	const char *path = semanage_path(store, file);
	unsigned int i;

	if (store == SEMANAGE_TMP) {
		switch (file) {
		case SEMANAGE_IBPKEYS_LOCAL:
		case SEMANAGE_IBENDPORTS_LOCAL:
		case SEMANAGE_PORTS_LOCAL:
		case SEMANAGE_INTERFACES_LOCAL:
		case SEMANAGE_NODES_LOCAL:
		case SEMANAGE_BOOLEANS_LOCAL:
		case SEMANAGE_SEUSERS_LOCAL:
		case SEMANAGE_USERS_BASE_LOCAL:
		case SEMANAGE_USERS_EXTRA_LOCAL:
		case SEMANAGE_STORE_FC_LOCAL:
		case SEMANAGE_STORE_FC_HOMEDIRS:
			break;
		case SEMANAGE_USERS_EXTRA:
		case SEMANAGE_STORE_FC:
		case SEMANAGE_STORE_SEUSERS:
			/* A sandbox with a kernel policy has its records. */
			if (access(semanage_path(store, SEMANAGE_STORE_KERNEL),
				   F_OK) == 0 ||
			    errno != ENOENT)
				return path;
			break;
		default:
			return path;
		}
	} else if (store != SEMANAGE_ACTIVE)
		return path;

	if (access(path, F_OK) == 0 || errno != ENOENT)
		return path;

	for (i = 0; i < semanage_n_ro_roots; i++) {
		const char *ropath = semanage_ro_active_path(i, file);

		if (ropath && access(ropath, F_OK) == 0)
			return ropath;
	}
	return path;
}

/* Given a store location (tmp or selinux) and a definition
 * number, return a fully-qualified path to that file or directory.
 * The caller must not alter the string returned (and hence why this
 * function return type is const).
 *
 * This function shall never return a NULL, assuming that
 * semanage_check_init() was previously called.
 */
const char *semanage_final_path(enum semanage_final_defs store,
				enum semanage_final_path_defs path_name)
{
	assert(semanage_final_paths[store][path_name]);
	return semanage_final_paths[store][path_name];
}

/*
 * Directories under which semanage.conf is searched, in order. This
 * mirrors the libselinux configuration-root search list so a vendor
 * can ship semanage.conf (carrying ro-store-root=) alongside the
 * read-only runtime tree. Overridable at build time.
 */
#ifndef SEMANAGE_CONF_DIRS
#define SEMANAGE_CONF_DIRS "/etc/selinux/", "/usr/lib/selinux/"
#endif

/* Return a fully-qualified path + filename to the semanage
 * configuration file. If semanage.conf file in the semanage
 * root is cannot be read, use the default semanage.conf as a
 * fallback.
 *
 * The caller is responsible for freeing the returned string.
 */
char *semanage_conf_path(void)
{
	static const char *dirs[] = { SEMANAGE_CONF_DIRS, NULL };
	char *conf = NULL;
	unsigned int i;

	/*
	 * Rooted at each configuration directory, then (for a chroot
	 * build) fall back to the host directory. Probe R_OK rather
	 * than F_OK: semanage_conf_parse() treats a fopen() failure as
	 * "use compiled-in defaults", so an unreadable higher-priority
	 * copy would otherwise mask a readable vendor copy under /usr/lib.
	 */
	for (i = 0; dirs[i]; i++) {
		free(conf);
		if (asprintf(&conf, "%s%s%s", semanage_root(), dirs[i],
			     SEMANAGE_CONF_FILE) < 0)
			return NULL;
		if (access(conf, R_OK) == 0)
			return conf;
	}
	if (semanage_root()[0] != '\0') {
		for (i = 0; dirs[i]; i++) {
			free(conf);
			if (asprintf(&conf, "%s%s", dirs[i],
				     SEMANAGE_CONF_FILE) < 0)
				return NULL;
			if (access(conf, R_OK) == 0)
				return conf;
		}
	}

	/*
	 * Nothing found; return the primary path so the caller's
	 * error message includes the canonical location.
	 */
	free(conf);
	if (asprintf(&conf, "%s%s%s", semanage_root(), dirs[0],
		     SEMANAGE_CONF_FILE) < 0)
		return NULL;
	return conf;
}

/* Recursively create a directory from a path string.  The directories that
 * it makes get @mode whatever the umask is.
 * Returns 0 on success, -errno on failure.
 */
static int mkdir_recursive(const char *path, mode_t mode)
{
	if (!path || !*path) {
		return -EINVAL;
	}

	char path_buffer[PATH_MAX] = { 0 };
	size_t len = strlen(path);
	/* + 1 for nullterm.  */
	if (len + 1 > sizeof(path_buffer)) {
		return -ENAMETOOLONG;
	}

	/* + 1 for nullterm.  */
	memcpy(path_buffer, path, len + 1);

	/* trim possible trailing slashes, except if '/' is the entire path.  */
	while (len > 1 && path_buffer[len - 1] == '/') {
		path_buffer[--len] = '\0';
	}

	const mode_t mask = umask(~mode & 0777);
	int ret = 0;

	for (char *pos = path_buffer + 1, *slash; (slash = strchr(pos, '/'));
	     pos = slash + 1) {
		*slash = '\0';
		if (mkdir(path_buffer, mode) != 0 && errno != EEXIST) {
			ret = -errno;
			goto out;
		}
		*slash = '/';
	}

	if (mkdir(path_buffer, mode) != 0 && errno != EEXIST) {
		ret = -errno;
	}

out:
	umask(mask);
	return ret;
}

/* The mode of a store root that was just made.  Only its owner gets into a
 * module store.  The store root is also the directory that the policy is
 * installed into when store-root is the directory of the SELinux
 * configuration: everybody has to get to the installed files then, and it
 * is the directories and the lock files inside of the store root that keep
 * the store private.
 */
static mode_t semanage_store_root_mode(void)
{
	struct stat root, final;

	if (stat(semanage_files[SEMANAGE_ROOT], &root) == 0 &&
	    stat(semanage_final[SEMANAGE_FINAL_SELINUX], &final) == 0 &&
	    root.st_dev == final.st_dev && root.st_ino == final.st_ino)
		return 0755;

	return 0700;
}

/**************** functions that create module store ***************/

/* Connected databases can retain path pointers. Filter the search order,
 * not the backing strings, once the writable tree has an identity. */
static void filter_ro_active_paths(const struct stat *active)
{
	unsigned int i, k = 0;
	struct stat sb;

	for (i = 0; i < semanage_n_ro_roots; i++) {
		const char *path =
			semanage_ro_active_path(i, SEMANAGE_TOPLEVEL);
		if (stat(path, &sb) == 0 && sb.st_dev == active->st_dev &&
		    sb.st_ino == active->st_ino)
			continue;
		semanage_ro_order[k++] = semanage_ro_order[i];
	}
	semanage_n_ro_roots = k;
	recheck_ro_roots = false;
}

/* Check that the semanage store exists.  If 'create' is non-zero then
 * create the directories.  Returns 0 if module store exists (either
 * already or just created), -1 if does not exist or could not be
 * read, or -2 if it could not create the store. */
int semanage_create_store(semanage_handle_t *sh, int create)
{
	struct stat sb;
	const char *path = semanage_files[SEMANAGE_ROOT];
	int fd;
	mode_t mask;

	if (stat(path, &sb) == -1) {
		if (errno == ENOENT && create) {
			/* First we create directories recursively with standard permissions so that
			   we don't screw up ownership of toplevel dirs such as `/var` in pkgmgr
			   environments.  */
			const int r = mkdir_recursive(path, (mode_t)0755);
			if (r != 0) {
				ERR(sh,
				    "Could not create module store at %s: %s.",
				    path, strerror(-r));
				return -2;
			}
			/* Now that we've created the directory tree, we set the permissions of the
			   target path. */
			if (chmod(path, semanage_store_root_mode()) != 0) {
				ERR(sh,
				    "Failed to chown module store at %s: %s.",
				    path, strerror(errno));
				return -2;
			}
		} else {
			if (create)
				ERR(sh,
				    "Could not read from module store at %s.",
				    path);
			return -1;
		}
	} else {
		if (!S_ISDIR(sb.st_mode)) {
			ERR(sh, "Module store at %s is not a directory.", path);
			return -1;
		}
	}
	/* We no longer need to use mkdir_recursive at this point: the toplevel
	   directory hierarchy has been created by now.  */
	path = semanage_path(SEMANAGE_ACTIVE, SEMANAGE_TOPLEVEL);
	if (stat(path, &sb) == -1) {
		if (errno == ENOENT && create) {
			mask = umask(0077);
			if (mkdir(path, S_IRWXU) == -1) {
				umask(mask);
				ERR(sh,
				    "Could not create module store, active subdirectory at %s.",
				    path);
				return -2;
			}
			umask(mask);
		} else {
			ERR(sh,
			    "Could not read from module store, active subdirectory at %s.",
			    path);
			return -1;
		}
	} else {
		if (!S_ISDIR(sb.st_mode)) {
			ERR(sh,
			    "Module store active subdirectory at %s is not a directory.",
			    path);
			return -1;
		}
	}
	if (recheck_ro_roots) {
		if (stat(path, &sb) < 0) {
			ERR(sh, "Could not stat active module store at %s.",
			    path);
			return -1;
		}
		filter_ro_active_paths(&sb);
	}
	path = semanage_path(SEMANAGE_ACTIVE, SEMANAGE_MODULES);
	if (stat(path, &sb) == -1) {
		if (errno == ENOENT && create) {
			mask = umask(0077);
			if (mkdir(path, S_IRWXU) == -1) {
				umask(mask);
				ERR(sh,
				    "Could not create module store, active modules subdirectory at %s.",
				    path);
				return -2;
			}
			umask(mask);
		} else {
			ERR(sh,
			    "Could not read from module store, active modules subdirectory at %s.",
			    path);
			return -1;
		}
	} else {
		if (!S_ISDIR(sb.st_mode)) {
			ERR(sh,
			    "Module store active modules subdirectory at %s is not a directory.",
			    path);
			return -1;
		}
	}
	path = semanage_files[SEMANAGE_READ_LOCK];
	if (stat(path, &sb) == -1) {
		if (errno == ENOENT && create) {
			mask = umask(0077);
			if ((fd = open(path,
				       O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC,
				       S_IRUSR | S_IWUSR)) == -1) {
				umask(mask);
				ERR(sh, "Could not create lock file at %s.",
				    path);
				return -2;
			}
			umask(mask);
			close(fd);
		} else {
			ERR(sh, "Could not read lock file at %s.", path);
			return -1;
		}
	} else {
		if (!S_ISREG(sb.st_mode)) {
			ERR(sh, "Object at %s is not a lock file.", path);
			return -1;
		}
	}
	return 0;
}

/* returns <0 if the active store cannot be read or doesn't exist
 * 0 if the store exists but the lock file cannot be accessed
 * SEMANAGE_CAN_READ if the store can be read and the lock file used
 * SEMANAGE_CAN_WRITE if the modules directory and binary policy dir can be written to
 */
int semanage_store_access_check(void)
{
	const char *path;
	int rc = -1;

	/* read access on active store */
	path = semanage_path_read(SEMANAGE_ACTIVE, SEMANAGE_TOPLEVEL);
	if (access(path, R_OK | X_OK) != 0)
		goto out;

	/* we can read the active store meaning it is managed
	 * so now we return 0 to indicate no error */
	rc = 0;

	/* read access on lock file required for locking
	 * write access necessary if the lock file does not exist
	 */
	path = semanage_files[SEMANAGE_READ_LOCK];
	if (access(path, R_OK) != 0) {
		char anc[PATH_MAX], *slash;

		if (access(path, F_OK) == 0) {
			goto out;
		}

		/*
		 * semanage_get_lock() will mkdir_recursive() the store
		 * root on demand, so predict success if any existing
		 * ancestor of <root>/<type> is writable.
		 */
		snprintf(anc, sizeof(anc), "%s", semanage_files[SEMANAGE_ROOT]);
		while (access(anc, F_OK) != 0 &&
		       (slash = strrchr(anc, '/')) != NULL) {
			if (slash == anc)
				slash++;
			*slash = '\0';
		}
		if (access(anc, R_OK | W_OK | X_OK) != 0) {
			goto out;
		}
	}

	/* everything needed for reading has been checked */
	rc = SEMANAGE_CAN_READ;

	/* check the modules directory */
	path = semanage_path(SEMANAGE_ACTIVE, SEMANAGE_MODULES);
	if (access(path, R_OK | W_OK | X_OK) != 0)
		goto out;

	rc = SEMANAGE_CAN_WRITE;

out:
	return rc;
}

/********************* other I/O functions *********************/

static int semanage_copy_dir_flags(semanage_handle_t *sh, const char *src,
				   const char *dst, int flag);

/* Callback used by scandir() to select files. */
static int semanage_filename_select(const struct dirent *d)
{
	if (d->d_name[0] == '.' &&
	    (d->d_name[1] == '\0' ||
	     (d->d_name[1] == '.' && d->d_name[2] == '\0')))
		return 0;
	return 1;
}

/* Copies a file from src to dst.  If dst already exists then
 * overwrite it.  Returns 0 on success, -1 on error. */
int semanage_copy_file(semanage_handle_t *sh, const char *src, const char *dst,
		       mode_t mode, bool syncrequired)
{
	int in, out, retval = 0, amount_read, n, errsv = errno;
	char tmp[PATH_MAX];
	char buf[4192];
	mode_t mask;

	/*
	 * The copy is first written to a file next to dst.  Its name must not
	 * be one that another file of that directory can have: the files in
	 * modules/disabled are named after modules, "NAME.tmp" is the name
	 * of a module, and '~' is a character that no module name has.
	 */
	n = snprintf(tmp, PATH_MAX, "%s~tmp", dst);
	if (n < 0 || n >= PATH_MAX)
		return -1;

	if ((in = open(src, O_RDONLY | O_CLOEXEC)) == -1) {
		return -1;
	}

	if (!mode)
		mode = S_IRUSR | S_IWUSR;

	mask = umask(0);
	if ((out = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode)) ==
	    -1) {
		umask(mask);
		errsv = errno;
		close(in);
		retval = -1;
		goto out;
	}
	umask(mask);
	while ((amount_read = read(in, buf, sizeof(buf))) > 0) {
		if (write_full(out, buf, amount_read) == -1) {
			if (errno)
				errsv = errno;
			else
				errsv = EIO;
			retval = -1;
			break;
		}
	}
	if (amount_read < 0) {
		errsv = errno;
		retval = -1;
	}
	close(in);
	if (syncrequired && fsync(out) < 0) {
		errsv = errno;
		retval = -1;
	}
	if (close(out) < 0 && errno != EINTR) {
		errsv = errno;
		retval = -1;
	}

	if (!retval) {
		if (rename(tmp, dst) == -1)
			return -1;
		semanage_setfiles(sh, dst);
	}
out:
	errno = errsv;
	return retval;
}

static int semanage_rename(semanage_handle_t *sh, const char *src,
			   const char *dst)
{
	int retval;

	retval = rename(src, dst);
	if (retval == 0 || errno != EXDEV)
		return retval;

	/* we can't use rename() due to filesystem limitation, lets try to copy files manually */
	WARN(sh,
	     "WARNING: rename(%s, %s) failed: %m, fall back to non-atomic semanage_copy_dir_flags()",
	     src, dst);
	if (semanage_copy_dir_flags(sh, src, dst, 1) == -1) {
		return -1;
	}
	return semanage_remove_directory(src);
}

/* Copies all of the files from src to dst, recursing into
 * subdirectories.  Returns 0 on success, -1 on error. */
static int semanage_copy_dir(semanage_handle_t *sh, const char *src,
			     const char *dst)
{
	return semanage_copy_dir_flags(sh, src, dst, 1);
}

/* Copies all of the dirs from src to dst, recursing into
 * subdirectories. If flag == 1, then copy regular files as
 * well. Returns 0 on success, -1 on error. */
static int semanage_copy_dir_flags(semanage_handle_t *sh, const char *src,
				   const char *dst, int flag)
{
	int i, len = 0, rc, retval = -1;
	struct stat sb;
	struct dirent **names = NULL;
	char path[PATH_MAX], path2[PATH_MAX];
	mode_t mask;

	if ((len = scandir(src, &names, semanage_filename_select, NULL)) ==
	    -1) {
		ERR(sh, "Could not read the contents of %s.", src);
		return -1;
	}

	if (stat(dst, &sb) != 0) {
		mask = umask(0077);
		if (mkdir(dst, S_IRWXU) != 0) {
			umask(mask);
			ERR(sh, "Could not create %s.", dst);
			goto cleanup;
		}
		umask(mask);

		semanage_setfiles(sh, dst);
	}

	for (i = 0; i < len; i++) {
		rc = snprintf(path, sizeof(path), "%s/%s", src,
			      names[i]->d_name);
		if (rc < 0 || (size_t)rc >= sizeof(path)) {
			errno = EOVERFLOW;
			goto cleanup;
		}
		/* stat() to see if this entry is a file or not since
		 * d_type isn't set properly on XFS */
		if (stat(path, &sb)) {
			goto cleanup;
		}
		rc = snprintf(path2, sizeof(path2), "%s/%s", dst,
			      names[i]->d_name);
		if (rc < 0 || (size_t)rc >= sizeof(path2)) {
			errno = EOVERFLOW;
			goto cleanup;
		}
		if (S_ISDIR(sb.st_mode)) {
			mask = umask(0077);
			if (mkdir(path2, 0700) == -1 ||
			    semanage_copy_dir_flags(sh, path, path2, flag) ==
				    -1) {
				umask(mask);
				goto cleanup;
			}
			umask(mask);
			semanage_setfiles(sh, path2);
		} else if (S_ISREG(sb.st_mode) && flag == 1) {
			mask = umask(0077);
			if (semanage_copy_file(sh, path, path2, sb.st_mode,
					       false) < 0) {
				umask(mask);
				goto cleanup;
			}
			umask(mask);
		}
	}
	retval = 0;
cleanup:
	for (i = 0; names != NULL && i < len; i++) {
		free(names[i]);
	}
	free(names);
	return retval;
}

/* Recursively removes the contents of a directory along with the
 * directory itself.  Returns 0 on success, non-zero on error. */
int semanage_remove_directory(const char *path)
{
	struct dirent **namelist = NULL;
	int num_entries, i, rc;
	if ((num_entries = scandir(path, &namelist, semanage_filename_select,
				   NULL)) == -1) {
		return -1;
	}
	for (i = 0; i < num_entries; i++) {
		char s[PATH_MAX];
		struct stat buf;
		rc = snprintf(s, sizeof(s), "%s/%s", path, namelist[i]->d_name);
		if (rc < 0 || (size_t)rc >= sizeof(s)) {
			errno = EOVERFLOW;
			return -2;
		}
		if (stat(s, &buf) == -1) {
			return -2;
		}
		if (S_ISDIR(buf.st_mode)) {
			int retval;
			if ((retval = semanage_remove_directory(s)) != 0) {
				return retval;
			}
		} else {
			if (unlink(s) == -1) {
				return -3;
			}
		}
		free(namelist[i]);
	}
	free(namelist);
	if (rmdir(path) == -1) {
		return -4;
	}
	return 0;
}

static int semanage_mkdir_mode(semanage_handle_t *sh, const char *path,
			       mode_t mode);

/* Makes the directory at @path and the missing ones above it, each with
 * @mode: see semanage_mkdir_mode(). */
static int semanage_mkpath_mode(semanage_handle_t *sh, const char *path,
				mode_t mode)
{
	char fn[PATH_MAX];
	char *c;
	int rc = 0;

	if (strlen(path) >= PATH_MAX) {
		return -1;
	}

	for (c = strcpy(fn, path) + 1; *c != '\0'; c++) {
		if (*c != '/') {
			continue;
		}

		*c = '\0';
		rc = semanage_mkdir_mode(sh, fn, mode);
		if (rc < 0) {
			goto cleanup;
		}
		*c = '/';
	}
	rc = semanage_mkdir_mode(sh, fn, mode);

cleanup:
	return rc;
}

/* Makes the directory at @path with @mode, whatever the umask is.  A
 * directory that is already there keeps the mode that it has. */
static int semanage_mkdir_mode(semanage_handle_t *sh, const char *path,
			       mode_t mode)
{
	int status = 0;
	struct stat sb;
	mode_t mask;

	/* check if directory already exists */
	if (stat(path, &sb) != 0) {
		/* make the directory */
		mask = umask(~mode & 0777);
		if (mkdir(path, mode) != 0) {
			umask(mask);
			ERR(sh, "Cannot make directory at %s", path);
			status = -1;
			goto cleanup;
		}
		umask(mask);
		semanage_setfiles(sh, path);
	} else {
		/* check that it really is a directory */
		if (!S_ISDIR(sb.st_mode)) {
			ERR(sh,
			    "Directory path taken by non-directory file at %s.",
			    path);
			status = -1;
			goto cleanup;
		}
	}

cleanup:
	return status;
}

/* The directories of the module store are private: only their owner gets
 * into them. */
int semanage_mkpath(semanage_handle_t *sh, const char *path)
{
	return semanage_mkpath_mode(sh, path, S_IRWXU);
}

int semanage_mkdir(semanage_handle_t *sh, const char *path)
{
	return semanage_mkdir_mode(sh, path, S_IRWXU);
}

/* Makes the directory at @path, which is the one that the policy is
 * installed into or one below it, and the missing ones above it.  These
 * are not directories of the store: processes without privileges read the
 * installed files, and a file that they cannot get to is one that is not
 * there for libselinux, which then reads the one of the next configuration
 * root instead.  So everybody may search these directories, whatever mode
 * the files themselves are given. */
static int semanage_mkpath_final(semanage_handle_t *sh, const char *path)
{
	return semanage_mkpath_mode(sh, path, (mode_t)0755);
}

/********************* sandbox management routines *********************/

/* Creates a sandbox for a single client. Returns 0 if a
 * sandbox was created, -1 on error.
 */
int semanage_make_sandbox(semanage_handle_t *sh)
{
	const char *sandbox = semanage_path(SEMANAGE_TMP, SEMANAGE_TOPLEVEL);
	struct stat buf;
	int errsv;
	mode_t mask;

	if (stat(sandbox, &buf) == -1) {
		if (errno != ENOENT) {
			ERR(sh, "Error scanning directory %s.", sandbox);
			return -1;
		}
		errno = 0;
	} else {
		/* remove the old sandbox */
		if (semanage_remove_directory(sandbox) != 0) {
			ERR(sh, "Error removing old sandbox directory %s.",
			    sandbox);
			return -1;
		}
	}

	mask = umask(0077);
	if (mkdir(sandbox, S_IRWXU) == -1 ||
	    semanage_copy_dir(sh,
			      semanage_path(SEMANAGE_ACTIVE, SEMANAGE_TOPLEVEL),
			      sandbox) == -1) {
		umask(mask);
		ERR(sh, "Could not copy files to sandbox %s.", sandbox);
		goto cleanup;
	}
	umask(mask);
	return 0;

cleanup:
	errsv = errno;
	semanage_remove_directory(sandbox);
	errno = errsv;
	return -1;
}

/* Create final temporary space. Returns -1 on error 0 on success. */
int semanage_make_final(semanage_handle_t *sh)
{
	int status = 0;
	int ret = 0;
	const char *path;
	struct stat sb;
	char fn[PATH_MAX];

	/* Create tmp dir if it does not exist. */
	ret = snprintf(fn, sizeof(fn), "%s%s%s", semanage_root(),
		       sh->conf->store_root_path,
		       semanage_final_prefix[SEMANAGE_FINAL_TMP]);
	if (ret < 0 || ret >= (int)sizeof(fn)) {
		ERR(sh, "Unable to compose the final tmp path.");
		status = -1;
		goto cleanup;
	}

	ret = semanage_mkdir(sh, fn);
	if (ret != 0) {
		ERR(sh,
		    "Unable to create temporary directory for final files at %s",
		    fn);
		status = -1;
		goto cleanup;
	}

	/* Delete store specific dir if it exists.  A file is one of this
	 * transaction because it is there, so nothing of an earlier one may
	 * stay: only a directory that is not there needs no removal, and one
	 * that cannot be read through, at any level, is not taken for that. */
	path = semanage_final_path(SEMANAGE_FINAL_TMP, SEMANAGE_FINAL_TOPLEVEL);
	if (lstat(path, &sb) == 0) {
		if (semanage_remove_directory(path) != 0) {
			ERR(sh,
			    "Could not remove the final files of an earlier transaction in %s.",
			    path);
			status = -1;
			goto cleanup;
		}
	} else if (errno != ENOENT) {
		ERR(sh, "Could not stat %s.", path);
		status = -1;
		goto cleanup;
	}

	// Build final directory structure
	int i;
	for (i = 1; i < SEMANAGE_FINAL_PATH_NUM; i++) {
		if (strlen(semanage_final_path(SEMANAGE_FINAL_TMP, i)) >=
		    sizeof(fn)) {
			ERR(sh, "Unable to compose the final paths.");
			status = -1;
			goto cleanup;
		}
		strcpy(fn, semanage_final_path(SEMANAGE_FINAL_TMP, i));
		ret = semanage_mkpath(sh, dirname(fn));
		if (ret < 0) {
			status = -1;
			goto cleanup;
		}
	}

cleanup:
	return status;
}

/* qsort comparison function for semanage_get_active_modules. */
static int semanage_get_active_modules_cmp(const void *a, const void *b)
{
	const semanage_module_info_t *aa = (const semanage_module_info_t *)a;
	const semanage_module_info_t *bb = (const semanage_module_info_t *)b;

	return strcmp(aa->name, bb->name);
}

int semanage_get_cil_paths(semanage_handle_t *sh,
			   semanage_module_info_t *modinfos, int num_modinfos,
			   char ***filenames)
{
	char path[PATH_MAX];
	char **names = NULL;

	int ret;
	int status = 0;
	int i = 0;

	names = calloc(num_modinfos, sizeof(*names));
	if (names == NULL) {
		ERR(sh, "Error allocating space for filenames.");
		return -1;
	}

	for (i = 0; i < num_modinfos; i++) {
		ret = semanage_module_find_path(sh, &modinfos[i],
						SEMANAGE_MODULE_PATH_CIL, path,
						sizeof(path));
		if (ret != 0) {
			status = -1;
			goto cleanup;
		}

		names[i] = strdup(path);

		if (names[i] == NULL) {
			status = -1;
			goto cleanup;
		}
	}

cleanup:
	if (status != 0) {
		for (i = 0; i < num_modinfos; i++) {
			free(names[i]);
		}
		free(names);
	} else {
		*filenames = names;
	}

	return status;
}

/* Scans the modules directory for the current semanage handler.  This
 * might be the active directory or sandbox, depending upon if the
 * handler has a transaction lock.  Allocates and fills in *modinfos
 * with an array of module infos; length of array is stored in
 * *num_modules. The caller is responsible for free()ing *modinfos and its
 * individual elements.	 Upon success returns 0, -1 on error.
 */
int semanage_get_active_modules(semanage_handle_t *sh,
				semanage_module_info_t **modinfo,
				int *num_modules)
{
	assert(sh);
	assert(modinfo);
	assert(num_modules);
	*modinfo = NULL;
	*num_modules = 0;

	int status = 0;
	int ret = 0;

	int i = 0;
	int j = 0;

	semanage_list_t *list = NULL;
	const semanage_list_t *found = NULL;

	semanage_module_info_t *all_modinfos = NULL;
	int all_modinfos_len = 0;

	void *tmp = NULL;

	/* get all modules */
	ret = semanage_module_list_all(sh, &all_modinfos, &all_modinfos_len);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	if (all_modinfos_len == 0) {
		goto cleanup;
	}

	/* allocate enough for worst case */
	(*modinfo) = calloc(all_modinfos_len, sizeof(**modinfo));
	if ((*modinfo) == NULL) {
		ERR(sh, "Error allocating space for module information.");
		status = -1;
		goto cleanup;
	}

	/* for each highest priority, enabled module get its path */
	semanage_list_destroy(&list);
	j = 0;
	for (i = 0; i < all_modinfos_len; i++) {
		/* check if enabled */
		if (all_modinfos[i].enabled != 1)
			continue;

		/* check if we've seen this before (i.e. highest priority) */
		found = semanage_list_find(list, all_modinfos[i].name);
		if (found == NULL) {
			ret = semanage_list_push(&list, all_modinfos[i].name);
			if (ret != 0) {
				ERR(sh,
				    "Failed to add module name to list of known names.");
				status = -1;
				goto cleanup;
			}
		} else
			continue;

		if (semanage_module_info_clone(sh, &all_modinfos[i],
					       &(*modinfo)[j]) != 0) {
			status = -1;
			goto cleanup;
		}

		j += 1;
	}

	*num_modules = j;

	if (j == 0) {
		free(*modinfo);
		*modinfo = NULL;
		goto cleanup;
	}

	/* realloc the array to its min size */
	tmp = realloc(*modinfo, j * sizeof(**modinfo));
	if (tmp == NULL) {
		ERR(sh, "Error allocating space for filenames.");
		status = -1;
		goto cleanup;
	}
	*modinfo = tmp;

	/* sort array on module name */
	qsort(*modinfo, *num_modules, sizeof(**modinfo),
	      semanage_get_active_modules_cmp);

cleanup:
	semanage_list_destroy(&list);

	for (i = 0; i < all_modinfos_len; i++) {
		semanage_module_info_destroy(sh, &all_modinfos[i]);
	}
	free(all_modinfos);

	if (status != 0) {
		for (i = 0; i < j; i++) {
			semanage_module_info_destroy(sh, &(*modinfo)[i]);
		}
		free(*modinfo);
		*modinfo = NULL;
		*num_modules = 0;
	}

	return status;
}

/******************* routines that run external programs *******************/

/* Appends a single character to a string.  Returns a pointer to the
 * realloc()ated string.  If out of memory return NULL; original
 * string will remain untouched.
 */
static char *append(char *s, char c)
{
	size_t len = (s == NULL ? 0 : strlen(s));
	char *new_s = realloc(s, len + 2);
	if (new_s == NULL) {
		return NULL;
	}
	s = new_s;
	s[len] = c;
	s[len + 1] = '\0';
	return s;
}

/* Append string 't' to string 's', realloc()ating 's' as needed.  't'
 * may be safely free()d afterwards.  Returns a pointer to the
 * realloc()ated 's'.  If out of memory return NULL; original strings
 * will remain untouched.
 */
static char *append_str(char *s, const char *t)
{
	size_t s_len = (s == NULL ? 0 : strlen(s));
	size_t t_len;
	char *new_s;

	if (t == NULL) {
		return s;
	}
	t_len = strlen(t);
	new_s = realloc(s, s_len + t_len + 1);
	if (new_s == NULL) {
		return NULL;
	}
	s = new_s;
	memcpy(s + s_len, t, t_len);
	s[s_len + t_len] = '\0';
	return s;
}

/*
 * Append an argument string to an argument vector.  Replaces the
 * argument pointer passed in.  Returns -1 on error.  Increments
 * 'num_args' on success.  The vector always has a NULL after its last
 * argument, so that free_argv() can be used on it after an error too.
 */
static int append_arg(char ***argv, int *num_args, const char *arg)
{
	char **a;

	a = realloc(*argv, sizeof(**argv) * (*num_args + 2));
	if (a == NULL)
		return -1;

	*argv = a;
	a[*num_args] = NULL;
	a[*num_args + 1] = NULL;

	if (arg) {
		a[*num_args] = strdup(arg);
		if (!a[*num_args])
			return -1;
	}
	(*num_args)++;
	return 0;
}

/* free()s all strings within a null-terminated argument vector, as
 * well as the pointer itself. */
static void free_argv(char **argv)
{
	int i;
	for (i = 0; argv != NULL && argv[i] != NULL; i++) {
		free(argv[i]);
	}
	free(argv);
}

/* Take an argument string and split and place into an argument
 * vector.  Respect normal quoting, double-quoting, and backslash
 * conventions.	 Perform substitutions on $@ and $< symbols.  Returns
 * a NULL-terminated argument vector; caller is responsible for
 * free()ing the vector and its elements. */
static char **split_args(const char *arg0, char *arg_string,
			 const char *new_name, const char *old_name)
{
	char **argv = NULL, *s, *arg = NULL, *targ;
	int num_args = 0, in_quote = 0, in_dquote = 0, rc;

	rc = append_arg(&argv, &num_args, arg0);
	if (rc)
		goto cleanup;
	s = arg_string;
	/* parse the argument string one character at a time,
	 * respecting quotes and other special characters */
	while (s != NULL && *s != '\0') {
		switch (*s) {
		case '\\': {
			if (*(s + 1) == '\0') {
				targ = append(arg, '\\');
				if (targ == NULL)
					goto cleanup;
				arg = targ;
			} else {
				targ = append(arg, *(s + 1));
				if (targ == NULL)
					goto cleanup;
				arg = targ;
				s++;
			}
			break;
		}
		case '\'': {
			if (in_dquote) {
				targ = append(arg, *s);
				if (targ == NULL)
					goto cleanup;
				arg = targ;
			} else if (in_quote) {
				in_quote = 0;
			} else {
				in_quote = 1;
				targ = append(arg, '\0');
				if (targ == NULL)
					goto cleanup;
				arg = targ;
			}
			break;
		}
		case '\"': {
			if (in_quote) {
				targ = append(arg, *s);
				if (targ == NULL)
					goto cleanup;
				arg = targ;
			} else if (in_dquote) {
				in_dquote = 0;
			} else {
				in_dquote = 1;
				targ = append(arg, '\0');
				if (targ == NULL)
					goto cleanup;
				arg = targ;
			}
			break;
		}
		case '$': {
			switch (*(s + 1)) {
			case '@': {
				targ = append_str(arg, new_name);
				if (targ == NULL)
					goto cleanup;
				arg = targ;
				s++;
				break;
			}
			case '<': {
				targ = append_str(arg, old_name);
				if (targ == NULL)
					goto cleanup;
				arg = targ;
				s++;
				break;
			}
			default: {
				targ = append(arg, *s);
				if (targ == NULL)
					goto cleanup;
				arg = targ;
			}
			}
			break;
		}
		default: {
			if (isspace((unsigned char)*s) && !in_quote &&
			    !in_dquote) {
				if (arg != NULL) {
					rc = append_arg(&argv, &num_args, arg);
					if (rc)
						goto cleanup;
					free(arg);
					arg = NULL;
				}
			} else {
				if ((targ = append(arg, *s)) == NULL) {
					goto cleanup;
				} else {
					arg = targ;
				}
			}
		}
		}
		s++;
	}
	if (arg != NULL) {
		rc = append_arg(&argv, &num_args, arg);
		if (rc)
			goto cleanup;
		free(arg);
		arg = NULL;
	}
	/* explicitly add a NULL at the end */
	rc = append_arg(&argv, &num_args, NULL);
	if (rc)
		goto cleanup;
	return argv;
cleanup:
	free_argv(argv);
	free(arg);
	return NULL;
}

/* Take the arguments given in v->args and expand any $ macros within.
 * Split the arguments into different strings (argv).  Next fork and
 * execute the process.	 BE SURE THAT ALL FILE DESCRIPTORS ARE SET TO
 * CLOSE-ON-EXEC.  Take the return value of the child process and
 * return it, -1 on error.
 */
static int semanage_exec_prog(semanage_handle_t *sh, external_prog_t *e,
			      const char *new_name, const char *old_name)
{
	char **argv;
	pid_t forkval, waited;
	int status = 0;

	argv = split_args(e->path, e->args, new_name, old_name);
	if (argv == NULL) {
		ERR(sh, "Out of memory!");
		return -1;
	}

	/* no need to use pthread_atfork() -- child will not be using
	 * any mutexes. */
	forkval = fork();
	if (forkval == 0) {
		/* child process.  file descriptors will be closed
		 * because they were set as close-on-exec. */
		execve(e->path, argv, NULL);
		_exit(EXIT_FAILURE); /* if execve() failed */
	}

	free_argv(argv);

	if (forkval == -1) {
		ERR(sh, "Error while forking process.");
		return -1;
	}

	/* parent process.  wait for child to finish.  A signal that the
	 * caller handles ends the wait and not the child: wait again, the
	 * child is not done and what it does is not to be undone beside
	 * it. */
	do {
		waited = waitpid(forkval, &status, 0);
	} while (waited == -1 && errno == EINTR);
	if (waited == -1 || !WIFEXITED(status)) {
		ERR(sh, "Child process %s did not exit cleanly.", e->path);
		return -1;
	}
	return WEXITSTATUS(status);
}

/* reloads the policy pointed to by the handle, used locally by install
 * and exported for user reload requests */
int semanage_reload_policy(semanage_handle_t *sh)
{
	int r = 0;

	if (!sh)
		return -1;

	if ((r = semanage_exec_prog(sh, sh->conf->load_policy, "", "")) != 0) {
		ERR(sh, "load_policy returned error code %d.", r);
	}
	return r;
}

/* This expands the file_context.tmpl file to file_context and homedirs.template */
int semanage_split_fc(semanage_handle_t *sh)
{
	FILE *file_con = NULL;
	int fc = -1, hd = -1, retval = -1;
	char buf[PATH_MAX] = { 0 };

	/* I use fopen here instead of open so that I can use fgets which only reads a single line */
	file_con = fopen(semanage_path(SEMANAGE_TMP, SEMANAGE_FC_TMPL), "re");
	if (!file_con) {
		ERR(sh, "Could not open %s for reading.",
		    semanage_path(SEMANAGE_TMP, SEMANAGE_FC_TMPL));
		goto cleanup;
	}

	fc = open(semanage_path(SEMANAGE_TMP, SEMANAGE_STORE_FC),
		  O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR);
	if (fc < 0) {
		ERR(sh, "Could not open %s for writing.",
		    semanage_path(SEMANAGE_TMP, SEMANAGE_STORE_FC));
		goto cleanup;
	}
	hd = open(semanage_path(SEMANAGE_TMP, SEMANAGE_HOMEDIR_TMPL),
		  O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR);
	if (hd < 0) {
		ERR(sh, "Could not open %s for writing.",
		    semanage_path(SEMANAGE_TMP, SEMANAGE_HOMEDIR_TMPL));
		goto cleanup;
	}

	while (fgets_unlocked(buf, PATH_MAX, file_con)) {
		/*
		 * Divert only the lines that genhomedircon selects (see its
		 * *_PRED() functions). ROLE is substituted within those lines
		 * but does not select a line, so a line that merely contains
		 * it is a regular entry and would otherwise be lost.
		 */
		if (!strncmp(buf, "HOME_DIR", 8) ||
		    !strncmp(buf, "HOME_ROOT", 9) || strstr(buf, "USER")) {
			/* This contains one of the template variables, write it to homedir.template */
			if (write_full(hd, buf, strlen(buf)) < 0) {
				ERR(sh, "Write to %s failed.",
				    semanage_path(SEMANAGE_TMP,
						  SEMANAGE_HOMEDIR_TMPL));
				goto cleanup;
			}
		} else {
			if (write_full(fc, buf, strlen(buf)) < 0) {
				ERR(sh, "Write to %s failed.",
				    semanage_path(SEMANAGE_TMP,
						  SEMANAGE_STORE_FC));
				goto cleanup;
			}
		}
	}

	retval = 0;
cleanup:
	if (file_con)
		fclose(file_con);
	if (fc >= 0)
		if (close(fc) == -1 && errno != EINTR)
			retval = -1;
	if (hd >= 0)
		if (close(hd) == -1 && errno != EINTR)
			retval = -1;

	return retval;
}

/*
 * Read file-context specifications from @src, sort them from least
 * to most specific using the same heuristic as the policy-supplied
 * file_contexts (see semanage_fc_compare()), and write the result to
 * @dst. Comments in @src are dropped; the auto-generated header is
 * re-emitted. A missing @src is not an error.
 */
int semanage_sort_fc_file(semanage_handle_t *sh, const char *src,
			  const char *dst, mode_t mode)
{
	const char *header = "# This file is auto-generated by libsemanage\n"
			     "# Do not edit directly.\n\n";
	struct file_contents contents = {};
	char *sorted = NULL;
	size_t sorted_len = 0;
	int out = -1, retval = -1;
	mode_t mask;

	if (access(src, F_OK) != 0)
		return (errno == ENOENT) ? 0 : -1;

	if (map_compressed_file_allow_empty(sh, src, &contents) < 0) {
		ERR(sh, "Could not read %s.", src);
		return -1;
	}

	if (contents.len > 0 &&
	    semanage_fc_sort(sh, contents.data, contents.len, &sorted,
			     &sorted_len) < 0) {
		ERR(sh, "Could not sort file contexts from %s.", src);
		goto cleanup;
	}

	if (!mode)
		mode = S_IRUSR | S_IWUSR;
	mask = umask(0);
	out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
	umask(mask);
	if (out < 0) {
		ERR(sh, "Could not open %s for writing.", dst);
		goto cleanup;
	}
	if (write_full(out, header, strlen(header)) < 0) {
		ERR(sh, "Write to %s failed.", dst);
		goto cleanup;
	}

	if (sorted && sorted_len > 1 &&
	    write_full(out, sorted, sorted_len - 1) < 0) {
		ERR(sh, "Write to %s failed.", dst);
		goto cleanup;
	}

	if (close(out) < 0 && errno != EINTR) {
		out = -1;
		goto cleanup;
	}
	out = -1;

	semanage_setfiles(sh, dst);
	retval = 0;

cleanup:
	if (out >= 0)
		close(out);
	free(sorted);
	unmap_compressed_file(&contents);
	return retval;
}

static int sefcontext_compile(semanage_handle_t *sh, const char *path)
{
	int r;
	struct stat sb;

	if (stat(path, &sb) < 0) {
		if (errno != ENOENT) {
			ERR(sh, "Unable to access %s.", path);
			return -1;
		}

		return 0;
	}

	if ((r = semanage_exec_prog(sh, sh->conf->sefcontext_compile, path,
				    "")) != 0) {
		ERR(sh,
		    "sefcontext_compile returned error code %d. Compiling %s",
		    r, path);
		return -1;
	}

	return 0;
}

static int semanage_validate_and_compile_fcontexts(semanage_handle_t *sh)
{
	int status = -1;

	if (sh->do_check_contexts) {
		int ret;
		ret = semanage_exec_prog(sh, sh->conf->setfiles,
					 semanage_final_path(SEMANAGE_FINAL_TMP,
							     SEMANAGE_KERNEL),
					 semanage_final_path(SEMANAGE_FINAL_TMP,
							     SEMANAGE_FC));
		if (ret != 0) {
			ERR(sh, "setfiles returned error code %d.", ret);
			goto cleanup;
		}
	}

	if (sefcontext_compile(sh, semanage_final_path(SEMANAGE_FINAL_TMP,
						       SEMANAGE_FC)) != 0) {
		goto cleanup;
	}
	semanage_setfiles(sh, semanage_final_path(SEMANAGE_FINAL_TMP,
						  SEMANAGE_FC_BIN));

	if (sefcontext_compile(sh, semanage_final_path(SEMANAGE_FINAL_TMP,
						       SEMANAGE_FC_LOCAL)) !=
	    0) {
		goto cleanup;
	}
	semanage_setfiles(sh, semanage_final_path(SEMANAGE_FINAL_TMP,
						  SEMANAGE_FC_LOCAL_BIN));

	if (sefcontext_compile(sh, semanage_final_path(SEMANAGE_FINAL_TMP,
						       SEMANAGE_FC_HOMEDIRS)) !=
	    0) {
		goto cleanup;
	}
	semanage_setfiles(sh, semanage_final_path(SEMANAGE_FINAL_TMP,
						  SEMANAGE_FC_HOMEDIRS_BIN));

	status = 0;
cleanup:
	return status;
}

/* Where the vendor keeps the files of a store, see selinux_config(5): the
 * policy loader looks there as well, and nothing there is changed here.
 */
#define SEMANAGE_VENDOR_SELINUX "/usr/lib/selinux/"

/* Tell whether @entry is the name of a kernel policy as the policy loader
 * composes it, <name>.<version> with the version as a plain number, and set
 * @value to the version.
 */
static bool semanage_is_kernel_policy(const char *entry, const char *name,
				      size_t prefix_len, unsigned long *value)
{
	char number[32];
	char *end;

	if (strncmp(entry, name, prefix_len) != 0 ||
	    !isdigit((unsigned char)entry[prefix_len]))
		return false;
	errno = 0;
	*value = strtoul(entry + prefix_len, &end, 10);
	if (errno != 0 || *end != '\0')
		return false;
	snprintf(number, sizeof(number), "%lu", *value);
	return !strcmp(entry + prefix_len, number);
}

/* The policy loader goes down from the highest version that it can load,
 * and looks for policy.<version> in /etc/selinux/<store>/policy and then
 * in the directory of the vendor.  A policy of the vendor with a higher
 * version than the one that the commit installs is therefore the one that
 * would be loaded, now and at every boot, and it cannot be taken out of
 * the way like one of ours.  Returns 0 if there is none, -1 if there is
 * one or if that could not be found out.
 */
/* The installed kernel policy is <policy directory>/<name>.<version>.  Set
 * @name to the name, @prefix_len to its length up to the version and
 * @installed to the version, and compose in @fn the directory of the vendor
 * that the policy loader looks for such a file in as well.  Returns 0 on
 * success, -1 on error.
 */
static int semanage_vendor_policy_dir(semanage_handle_t *sh, char *fn,
				      size_t size, const char **name,
				      size_t *prefix_len,
				      unsigned long *installed)
{
	const char *dst =
		semanage_final_path(SEMANAGE_FINAL_SELINUX, SEMANAGE_KERNEL);
	const char *toplevel = semanage_final_path(SEMANAGE_FINAL_SELINUX,
						   SEMANAGE_FINAL_TOPLEVEL);
	const char *root = semanage_root();
	const char *vers, *store;
	int ret;

	*name = strrchr(dst, '/');
	vers = *name ? strrchr(*name, '.') : NULL;
	if (!vers || !isdigit((unsigned char)vers[1]) ||
	    strlen(toplevel) < strlen(root) + strlen(selinux_path()) ||
	    strncmp(dst, toplevel, strlen(toplevel)) != 0) {
		ERR(sh, "Unable to compose the final paths.");
		return -1;
	}
	(*name)++;
	vers++;
	*prefix_len = vers - *name;
	*installed = strtoul(vers, NULL, 10);
	store = toplevel + strlen(root) + strlen(selinux_path());

	/* the directory of dst, below the directory of the vendor */
	ret = snprintf(fn, size, "%s" SEMANAGE_VENDOR_SELINUX "%s%.*s", root,
		       store, (int)(*name - 1 - dst - strlen(toplevel)),
		       dst + strlen(toplevel));
	if (ret < 0 || (size_t)ret >= size) {
		ERR(sh, "Unable to compose the final paths.");
		return -1;
	}
	return 0;
}

/* The highest version of a policy that the policy loader takes, as
 * selinux_mkload_policy() has it.
 */
static unsigned long semanage_loadable_version(void)
{
	long loadable = sepol_policy_kern_vers_max();

	if (security_policyvers() > loadable)
		loadable = security_policyvers();
	return loadable;
}

static int semanage_check_vendor_policies(semanage_handle_t *sh)
{
	const char *name;
	size_t prefix_len;
	unsigned long installed, value;
	unsigned long loadable = semanage_loadable_version();
	char fn[PATH_MAX];
	struct dirent *entry;
	DIR *dir;
	int status = 0;

	if (semanage_vendor_policy_dir(sh, fn, sizeof(fn), &name, &prefix_len,
				       &installed) < 0)
		return -1;

	dir = opendir(fn);
	if (dir == NULL) {
		if (errno == ENOENT || errno == ENOTDIR)
			return 0;
		ERR(sh, "Could not open directory %s.", fn);
		return -1;
	}
	for (;;) {
		errno = 0;
		entry = readdir(dir);
		if (entry == NULL) {
			if (errno != 0) {
				ERR(sh, "Could not read directory %s.", fn);
				status = -1;
			}
			break;
		}
		/* only a file that the policy loader would take */
		if (!semanage_is_kernel_policy(entry->d_name, name, prefix_len,
					       &value))
			continue;
		if (value > installed && value <= loadable) {
			ERR(sh,
			    "%s/%s would be loaded in place of the policy of version %lu that is to be installed. Set policy-version to %lu or higher in semanage.conf.",
			    fn, entry->d_name, installed, value);
			status = -1;
			break;
		}
	}
	closedir(dir);
	return status;
}

/* The installed kernel policy is <policy directory>/<name>.<version>.  Copy
 * the directory to @dir, and set @name to the name, @prefix_len to its
 * length up to the version and @installed to the version.  The paths are
 * set up once per process, so this is the name that is installed and not
 * the policy-version of this handle.  Returns 0 on success, -1 on error.
 */
static int semanage_kernel_policy_name(semanage_handle_t *sh, char *dir,
				       size_t size, const char **name,
				       size_t *prefix_len,
				       unsigned long *installed)
{
	const char *dst =
		semanage_final_path(SEMANAGE_FINAL_SELINUX, SEMANAGE_KERNEL);
	const char *slash = strrchr(dst, '/');
	const char *vers = slash ? strrchr(slash, '.') : NULL;

	if (!vers || !isdigit((unsigned char)vers[1]) || slash == dst ||
	    (size_t)(slash - dst) >= size) {
		ERR(sh, "Unable to compose the final paths.");
		return -1;
	}
	memcpy(dir, dst, slash - dst);
	dir[slash - dst] = '\0';
	*name = slash + 1;
	*prefix_len = vers + 1 - *name;
	*installed = strtoul(vers + 1, NULL, 10);
	return 0;
}

/* Tell whether @dir has a kernel policy that the policy loader takes, other
 * than the one of the version @skip if that is not 0.  Returns 1 if it has
 * one, 0 if not, and -1 if that could not be found out: the directory
 * cannot be read, or an entry with the name of a policy cannot be looked
 * at.
 */
static int semanage_dir_has_policy(semanage_handle_t *sh, const char *path,
				   const char *name, size_t prefix_len,
				   unsigned long skip)
{
	unsigned long loadable = semanage_loadable_version();
	unsigned long value;
	struct dirent *entry;
	struct stat sb;
	DIR *dir = opendir(path);
	int status = 0;

	if (dir == NULL) {
		if (errno == ENOENT || errno == ENOTDIR)
			return 0;
		ERR(sh, "Could not open directory %s.", path);
		return -1;
	}
	while (status == 0) {
		errno = 0;
		entry = readdir(dir);
		if (entry == NULL) {
			if (errno != 0) {
				ERR(sh, "Could not read directory %s.", path);
				status = -1;
			}
			break;
		}
		if (!semanage_is_kernel_policy(entry->d_name, name, prefix_len,
					       &value) ||
		    value > loadable || (skip && value == skip))
			continue;
		if (fstatat(dirfd(dir), entry->d_name, &sb,
			    AT_SYMLINK_NOFOLLOW) < 0) {
			/* removed since it was read: not there.  With any
			 * other error it may be a policy. */
			if (errno == ENOENT)
				continue;
			ERR(sh, "Could not stat %s/%s.", path, entry->d_name);
			status = -1;
		} else if (S_ISREG(sb.st_mode) || S_ISLNK(sb.st_mode)) {
			status = 1;
		}
	}
	closedir(dir);
	return status;
}

/* Tell whether the policy loader finds a kernel policy without the one that
 * the commit installs: in the policy directory under another version, or in
 * the directory of the vendor.  @skip is the version of that policy.
 * Returns 1 if it does, 0 if not, and -1 if that could not be found out.
 */
static int semanage_other_policy(semanage_handle_t *sh, unsigned long skip)
{
	char path[PATH_MAX];
	const char *name;
	size_t prefix_len;
	unsigned long installed;
	int status;

	if (semanage_kernel_policy_name(sh, path, sizeof(path), &name,
					&prefix_len, &installed) < 0)
		return -1;
	status = semanage_dir_has_policy(sh, path, name, prefix_len, skip);
	if (status != 0)
		return status;
	if (semanage_vendor_policy_dir(sh, path, sizeof(path), &name,
				       &prefix_len, &installed) < 0)
		return -1;
	return semanage_dir_has_policy(sh, path, name, prefix_len, 0);
}

struct semanage_prev;
static int semanage_remove_higher_policies(semanage_handle_t *sh,
					   const struct semanage_prev *prev);

/* A load of the installed policy that is still to be made is noted by this
 * file in the directory of the installed files.  The record of the files
 * that a failed commit has kept says the same as long as it is there, see
 * semanage_restore_final(), but it goes when the next commit begins to keep
 * files of its own, and that commit need not load a policy, or get that
 * far.  The note stays until a policy is loaded, or until a caller that
 * does not load the policy has a transaction begin or installs a policy.
 */
#define SEMANAGE_FINAL_RELOAD "/.semanage-reload"

static int semanage_reload_path(semanage_handle_t *sh, char *path, size_t size)
{
	int ret = snprintf(path, size, "%s" SEMANAGE_FINAL_RELOAD,
			   semanage_final_path(SEMANAGE_FINAL_SELINUX,
					       SEMANAGE_FINAL_TOPLEVEL));

	if (ret < 0 || (size_t)ret >= size) {
		errno = ENAMETOOLONG;
		ERR(sh, "Unable to compose the final paths.");
		return -1;
	}
	return 0;
}

/* Tell whether a load of the installed policy is noted as still to be made.
 * Return 1 if it is, 0 if it is not, and -1 on error.
 */
static int semanage_reload_pending(semanage_handle_t *sh)
{
	char path[PATH_MAX];
	struct stat sb;

	if (semanage_reload_path(sh, path, sizeof(path)) < 0)
		return -1;
	if (lstat(path, &sb) == 0)
		return 1;
	if (errno != ENOENT) {
		ERR(sh, "Could not stat %s.", path);
		return -1;
	}
	return 0;
}

/* Note that a load of the installed policy is still to be made.  Return 0
 * on success, -1 on error.
 */
static int semanage_reload_note(semanage_handle_t *sh)
{
	char path[PATH_MAX];
	int fd;

	if (semanage_reload_path(sh, path, sizeof(path)) < 0)
		return -1;
	fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC,
		  S_IRUSR | S_IWUSR);
	if (fd < 0 || fsync(fd) < 0) {
		ERR(sh, "Could not create %s.", path);
		if (fd >= 0)
			close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

/* Remove the note of a load that is still to be made.  Return 0 on success
 * or if there is none, -1 on error.  errno is left as it is on success.
 */
static int semanage_reload_done(semanage_handle_t *sh)
{
	char path[PATH_MAX];
	int errsv = errno;

	if (semanage_reload_path(sh, path, sizeof(path)) < 0)
		return -1;
	if (unlink(path) < 0 && errno != ENOENT) {
		ERR(sh, "Could not remove %s.", path);
		return -1;
	}
	errno = errsv;
	return 0;
}

/* Tell whether the store of the handle is the one whose policy is the loaded
 * one.  Return 1 if it is, 0 if it is not, and -1 on error.
 */
static int semanage_final_is_loaded(semanage_handle_t *sh)
{
	/* This stats what libselinux says the active store is (according to config)
	 * and what we are installing to, to decide if they are the same store. If
	 * they are not then we do not reload policy.
	 */
	const char *really_active_store = selinux_policy_root();
	struct stat astore;
	struct stat istore;
	const char *storepath = semanage_final_path(SEMANAGE_FINAL_SELINUX,
						    SEMANAGE_FINAL_TOPLEVEL);

	if (stat(really_active_store, &astore) == 0) {
		if (stat(storepath, &istore)) {
			ERR(sh, "Could not stat store path %s.", storepath);
			return -1;
		}

		if (!(astore.st_ino == istore.st_ino &&
		      astore.st_dev == istore.st_dev)) {
			/* They are not the same store */
			return 0;
		}
	} else if (errno == ENOENT &&
		   strcmp(really_active_store, storepath) != 0) {
		errno = 0;
		return 0;
	}

	return 1;
}

/* Load the installed policy, if the store is the one whose policy is the
 * loaded one.  No load is left to be made after that.  Return 0 on success,
 * -1 on error.
 */
static int semanage_load_final(semanage_handle_t *sh)
{
	int loaded = semanage_final_is_loaded(sh);

	if (loaded < 0 || (loaded > 0 && semanage_reload_policy(sh)))
		return -1;
	/* a note that stays has the next transaction load once more */
	(void)semanage_reload_done(sh);
	return 0;
}

/* Note in @exists, for each file of the final tmp, whether it is there.
 * Return 0 on success, -1 if a file could not be checked.
 */
static int semanage_scan_final_tmp(semanage_handle_t *sh, bool *exists)
{
	const char *src;
	struct stat sb;
	int i;

	/* i = 1 since the top level directory is never installed. */
	for (i = 1; i < SEMANAGE_FINAL_PATH_NUM; i++) {
		src = semanage_final_path(SEMANAGE_FINAL_TMP, i);
		exists[i] = (stat(src, &sb) == 0);
		if (!exists[i] && errno != ENOENT) {
			ERR(sh, "Unable to access %s.", src);
			return -1;
		}
	}

	return 0;
}

/* Load the contexts of the final tmp into the final selinux directory.
 * @exists tells which files to load, see semanage_scan_final_tmp().  The
 * kernel policies with a higher version than the one that is installed,
 * which @prev names, are taken out of the way before the policy is loaded.
 * Return 0 on success, -3 on error.
 */
static int semanage_install_final_tmp(semanage_handle_t *sh, const bool *exists,
				      const struct semanage_prev *prev)
{
	int status = -3;
	int ret = 0;
	int i = 0;
	const char *src = NULL;
	const char *dst = NULL;
	char fn[PATH_MAX];

	/* For each of the final files install it if it exists.
	 * i = 1 to avoid copying the top level directory.
	 */
	for (i = 1; i < SEMANAGE_FINAL_PATH_NUM; i++) {
		src = semanage_final_path(SEMANAGE_FINAL_TMP, i);
		dst = semanage_final_path(SEMANAGE_FINAL_SELINUX, i);

		/* skip file if src doesn't exist */
		if (!exists[i])
			continue;

		/* skip genhomedircon if configured */
		if (sh->conf->disable_genhomedircon &&
		    i == SEMANAGE_FC_HOMEDIRS)
			continue;

		if (strlen(dst) >= sizeof(fn)) {
			ERR(sh, "Unable to compose the final paths.");
			status = -1;
			goto cleanup;
		}
		strcpy(fn, dst);
		ret = semanage_mkpath_final(sh, dirname(fn));
		if (ret < 0) {
			goto cleanup;
		}

		ret = semanage_copy_file(sh, src, dst, sh->conf->file_mode,
					 true);
		if (ret < 0) {
			ERR(sh, "Could not copy %s to %s.", src, dst);
			goto cleanup;
		}
	}

	/* A kernel policy with a higher version than the one installed
	 * above is what the policy is loaded from as long as it is there.
	 * Take those out of the way before the policy is loaded: they are
	 * kept with the other files of before, see semanage_save_final().
	 */
	if (semanage_remove_higher_policies(sh, prev) < 0) {
		status = -1;
		goto cleanup;
	}

	if (sh->do_reload && semanage_load_final(sh) != 0)
		goto cleanup;

	status = 0;
cleanup:
	return status;
}

/* What semanage_save_final() keeps to undo an install that fails is in a
 * directory of its own in the directory of the installed files, and so in
 * their file system.  A file that the commit installs is kept there as it
 * is, by a link to it, while the commit puts its own file in its place:
 * putting it back gives the file itself, with its mode, owner, group, ACL
 * and label, and a symbolic link is one again.  A file that the commit does
 * not install is not touched, and nothing is kept for it.
 *
 * The policy loader takes the kernel policy with the highest version that
 * it finds.  The ones with a higher version than the policy that the commit
 * installs are kept in the same way, and the install removes them where
 * they were: see semanage_find_higher_policies().
 *
 * The record names the files that are kept and those that were not there,
 * and has the commit number of the store that they belong to, as its own
 * directory has it, and the one that the store gets with the commit.  It is written last and by a rename,
 * and is removed first: the kept files count if and only if it is there,
 * and the commit is made when it is gone.  The number of the active store
 * does not tell: it is that of the commit while its files are installed,
 * and stays that if the store of before cannot be put back.
 */
#define SEMANAGE_FINAL_PREV "/.semanage-prev"
#define SEMANAGE_FINAL_PREV_RECORD "/record"
#define SEMANAGE_FINAL_PREV_LINK "/link.tmp"
#define SEMANAGE_FINAL_PREV_HIGHER 64

enum semanage_prev_file {
	PREV_UNTOUCHED = 0, /* not a file that the commit installs */
	PREV_KEPT, /* the installed file is kept */
	PREV_ABSENT, /* there was no installed file */
};

struct semanage_prev {
	/* The commit number that the store which the kept files are of has in
	 * its own directory: 0 if it has none, as before the first commit. */
	int old;
	int new; /* commit number of the store that replaces it */
	enum semanage_prev_file file[SEMANAGE_FINAL_PATH_NUM];
	/* The version in the name of the kernel policy that the commit
	 * installs.  The record is read by a later process as well, which
	 * has another name for its own if policy-version was changed. */
	unsigned long kernel;
	/* the versions of the kernel policies with a higher version than the
	 * one that the commit installs, which are kept as well */
	unsigned long higher[SEMANAGE_FINAL_PREV_HIGHER];
	unsigned int num_higher;
};

/* Tell whether there is a policy to load again when the files that @prev
 * names are the installed ones: the commit has installed a policy, which it
 * may have loaded, and the policy loader finds one without it.  That is the
 * policy that the commit has replaced or one with a higher version that it
 * has removed.  If the commit has installed its policy under a name that
 * was free, it is a policy with a lower version or one of the vendor, which
 * were not in its way and are where they were.  A policy is taken to be
 * there if that cannot be found out.
 */
static bool semanage_prev_loads(semanage_handle_t *sh,
				const struct semanage_prev *prev)
{
	if (prev->file[SEMANAGE_KERNEL] == PREV_KEPT || prev->num_higher)
		return true;
	return prev->file[SEMANAGE_KERNEL] == PREV_ABSENT &&
	       semanage_other_policy(sh, prev->kernel) != 0;
}

/* Compose in @suffix what the installed kernel policy of version @vers has
 * after the directory of the installed files.  Return 0 on success, -1 on
 * error.
 */
static int semanage_higher_suffix(semanage_handle_t *sh, unsigned long vers,
				  char *suffix, size_t size)
{
	const char *kernel = semanage_final_suffix[SEMANAGE_KERNEL];
	const char *dot = strrchr(kernel, '.');
	int ret;

	ret = dot ? snprintf(suffix, size, "%.*s%lu", (int)(dot + 1 - kernel),
			     kernel, vers) :
		    -1;
	if (ret < 0 || (size_t)ret >= size) {
		errno = ENAMETOOLONG;
		ERR(sh, "Unable to compose the final paths.");
		return -1;
	}
	return 0;
}

/* The version in the name of the kernel policy that this process installs. */
static unsigned long semanage_kernel_suffix_version(void)
{
	const char *dot = strrchr(semanage_final_suffix[SEMANAGE_KERNEL], '.');

	return dot ? strtoul(dot + 1, NULL, 10) : 0;
}

/* Compose in @suffix what the installed file @i of the commit that @prev
 * is the record of has after the directory of the installed files.  Return
 * 0 on success, -1 on error.
 */
static int semanage_prev_suffix(semanage_handle_t *sh,
				const struct semanage_prev *prev, int i,
				char *suffix, size_t size)
{
	int ret;

	if (i == SEMANAGE_KERNEL)
		return semanage_higher_suffix(sh, prev->kernel, suffix, size);
	ret = snprintf(suffix, size, "%s", semanage_final_suffix[i]);
	if (ret < 0 || (size_t)ret >= size) {
		errno = ENAMETOOLONG;
		ERR(sh, "Unable to compose the final paths.");
		return -1;
	}
	return 0;
}

/* Compose the name of @name in the directory of the kept files.  Return 0
 * on success, -1 if it does not fit.
 */
static int semanage_prev_path(semanage_handle_t *sh, const char *name,
			      char *path, size_t size)
{
	int ret = snprintf(path, size, "%s%s%s",
			   semanage_final_path(SEMANAGE_FINAL_SELINUX,
					       SEMANAGE_FINAL_TOPLEVEL),
			   SEMANAGE_FINAL_PREV, name);

	if (ret < 0 || (size_t)ret >= size) {
		errno = ENAMETOOLONG;
		ERR(sh, "Unable to compose the final paths.");
		return -1;
	}
	return 0;
}

/* Makes the directory @path of the kept files, or one below it.  Only its
 * owner gets into it.  It is in the directory that the policy is installed
 * into, and the first commit makes that one here, before it installs a
 * file: see semanage_mkpath_final() for its mode.  Return 0 on success, -1
 * on error.
 */
static int semanage_prev_mkpath(semanage_handle_t *sh, const char *path)
{
	const char *toplevel = semanage_final_path(SEMANAGE_FINAL_SELINUX,
						   SEMANAGE_FINAL_TOPLEVEL);

	if (semanage_mkpath_final(sh, toplevel) < 0)
		return -1;
	return semanage_mkpath(sh, path);
}

/* Read the record of the kept files.  Return 1 if there is one, 0 if there
 * is none, and -1 if that cannot be told or if it cannot be read: a record
 * that is there and says nothing leaves the kept files as they are.
 */
static int semanage_prev_read(semanage_handle_t *sh, struct semanage_prev *prev)
{
	char path[PATH_MAX];
	char *line = NULL;
	const char *name;
	const char *kernel = semanage_final_suffix[SEMANAGE_KERNEL];
	const char *dot = strrchr(kernel, '.');
	size_t size = 0;
	ssize_t len;
	FILE *fp;
	int i, n, status = -1;
	unsigned int j;
	unsigned long vers;
	bool end = false;
	enum semanage_prev_file what;

	memset(prev, 0, sizeof(*prev));
	prev->old = -1;
	prev->kernel = semanage_kernel_suffix_version();
	if (semanage_prev_path(sh, SEMANAGE_FINAL_PREV_RECORD, path,
			       sizeof(path)) < 0)
		return -1;
	fp = fopen(path, "re");
	if (!fp) {
		if (errno == ENOENT)
			return 0;
		ERR(sh, "Could not open %s.", path);
		return -1;
	}
	while ((len = getline(&line, &size, fp)) > 0) {
		if (end || line[len - 1] != '\n' || strlen(line) != (size_t)len)
			goto invalid;
		line[len - 1] = '\0';
		if (prev->old < 0) {
			n = 0;
			if (sscanf(line, "commit %d %d%n", &prev->old,
				   &prev->new, &n) != 2 ||
			    n == 0 || line[n] != '\0' || prev->old < 0 ||
			    prev->new < 0) {
				prev->old = -1;
				goto invalid;
			}
			continue;
		}
		if (!strcmp(line, "end")) {
			end = true;
			continue;
		}
		if (!strncmp(line, "higher ", 7)) {
			/* a kernel policy, named once: that its version
			 * is higher than the one of the policy that the
			 * commit installs is looked at below */
			name = line + 7;
			if (!dot || strncmp(name, kernel, dot + 1 - kernel) ||
			    !semanage_is_kernel_policy(
				    name, kernel, dot + 1 - kernel, &vers) ||
			    prev->num_higher == SEMANAGE_FINAL_PREV_HIGHER)
				goto invalid;
			for (j = 0; j < prev->num_higher; j++)
				if (prev->higher[j] == vers)
					goto invalid;
			prev->higher[prev->num_higher++] = vers;
			continue;
		}
		if (!strncmp(line, "kept ", 5)) {
			what = PREV_KEPT;
			name = line + 5;
		} else if (!strncmp(line, "absent ", 7)) {
			what = PREV_ABSENT;
			name = line + 7;
		} else {
			goto invalid;
		}
		for (i = 1; i < SEMANAGE_FINAL_PATH_NUM; i++)
			if (!strcmp(name, semanage_final_suffix[i]))
				break;
		/* The kernel policy of a commit that was made with another
		 * policy-version than this process has: the files to put
		 * back are those of that commit. */
		if (i == SEMANAGE_FINAL_PATH_NUM && dot &&
		    semanage_is_kernel_policy(name, kernel, dot + 1 - kernel,
					      &vers)) {
			i = SEMANAGE_KERNEL;
			if (prev->file[i] == PREV_UNTOUCHED)
				prev->kernel = vers;
		}
		if (i == SEMANAGE_FINAL_PATH_NUM ||
		    prev->file[i] != PREV_UNTOUCHED)
			goto invalid;
		prev->file[i] = what;
	}
	if (ferror(fp)) {
		ERR(sh, "Could not read %s.", path);
		goto out;
	}
	if (!end)
		goto invalid;
	/* the policies that were in the way of the one of the commit */
	for (j = 0; j < prev->num_higher; j++)
		if (prev->file[SEMANAGE_KERNEL] == PREV_UNTOUCHED ||
		    prev->higher[j] <= prev->kernel)
			goto invalid;
	status = 1;
	goto out;

invalid:
	errno = EINVAL;
	ERR(sh, "%s does not say which installed files a commit has kept.",
	    path);
out:
	free(line);
	fclose(fp);
	return status;
}

/* Write the record of the kept files.  Return 0 on success, -1 on error. */
static int semanage_prev_write(semanage_handle_t *sh,
			       const struct semanage_prev *prev)
{
	char path[PATH_MAX];
	char tmp[PATH_MAX];
	FILE *fp;
	int i, fd;
	unsigned int j;

	if (semanage_prev_path(sh, SEMANAGE_FINAL_PREV_RECORD, path,
			       sizeof(path)) < 0 ||
	    semanage_prev_path(sh, SEMANAGE_FINAL_PREV_RECORD ".tmp", tmp,
			       sizeof(tmp)) < 0)
		return -1;
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
		  S_IRUSR | S_IWUSR);
	fp = fd < 0 ? NULL : fdopen(fd, "w");
	if (!fp) {
		ERR(sh, "Could not create %s.", tmp);
		if (fd >= 0)
			close(fd);
		return -1;
	}
	fprintf(fp, "commit %d %d\n", prev->old, prev->new);
	for (i = 1; i < SEMANAGE_FINAL_PATH_NUM; i++) {
		if (prev->file[i] != PREV_UNTOUCHED)
			fprintf(fp, "%s %s\n",
				prev->file[i] == PREV_KEPT ? "kept" : "absent",
				semanage_final_suffix[i]);
	}
	for (j = 0; j < prev->num_higher; j++) {
		/* path stands for the name: it is not written to yet */
		if (semanage_higher_suffix(sh, prev->higher[j], path,
					   sizeof(path)) < 0) {
			fclose(fp);
			return -1;
		}
		fprintf(fp, "higher %s\n", path);
	}
	fprintf(fp, "end\n");
	if (fflush(fp) != 0 || ferror(fp) || fsync(fd) < 0) {
		ERR(sh, "Could not write %s.", tmp);
		fclose(fp);
		return -1;
	}
	if (fclose(fp) != 0 ||
	    semanage_prev_path(sh, SEMANAGE_FINAL_PREV_RECORD, path,
			       sizeof(path)) < 0 ||
	    rename(tmp, path) < 0) {
		ERR(sh, "Could not write %s.", path);
		return -1;
	}
	return 0;
}

/* Remove the record of the kept files, which do not count any more then.
 * Return 0 on success or if there is none, -1 on error.
 */
static int semanage_prev_discard(semanage_handle_t *sh)
{
	char path[PATH_MAX];

	if (semanage_prev_path(sh, SEMANAGE_FINAL_PREV_RECORD, path,
			       sizeof(path)) < 0)
		return -1;
	if (unlink(path) < 0 && errno != ENOENT) {
		ERR(sh, "Could not remove %s.", path);
		return -1;
	}
	return 0;
}

/* Remove the record, the kept files and their directory.  Only what
 * semanage_save_final() puts there is removed, and no link is followed.
 * Return 0 on success or if there is nothing, -1 on error.
 */
static int semanage_forget_final(semanage_handle_t *sh)
{
	char top[PATH_MAX];
	char path[PATH_MAX];
	char *dir, *name;
	unsigned long value;
	struct dirent *entry;
	DIR *kept;
	int i;

	/* the record goes first: the rest is nothing without it */
	if (semanage_prev_discard(sh) < 0)
		return -1;
	if (semanage_prev_path(sh, "", top, sizeof(top)) < 0 ||
	    semanage_prev_path(sh, SEMANAGE_FINAL_PREV_RECORD ".tmp", path,
			       sizeof(path)) < 0)
		return -1;
	(void)unlink(path);
	/* the link that a file was being put back by */
	if (semanage_prev_path(sh, SEMANAGE_FINAL_PREV_LINK, path,
			       sizeof(path)) < 0)
		return -1;
	(void)unlink(path);

	/* The kernel policies with a higher version were named by the
	 * record: whatever has the name of a kernel policy where they are
	 * kept. */
	if (semanage_prev_path(sh, semanage_final_suffix[SEMANAGE_KERNEL], path,
			       sizeof(path)) < 0)
		return -1;
	name = strrchr(path, '/');
	*name++ = '\0';
	kept = strrchr(name, '.') ? opendir(path) : NULL;
	while (kept && (entry = readdir(kept)) != NULL) {
		if (semanage_is_kernel_policy(entry->d_name, name,
					      strrchr(name, '.') + 1 - name,
					      &value))
			(void)unlinkat(dirfd(kept), entry->d_name, 0);
	}
	if (kept)
		closedir(kept);

	for (i = 1; i < SEMANAGE_FINAL_PATH_NUM; i++) {
		if (semanage_prev_path(sh, semanage_final_suffix[i], path,
				       sizeof(path)) < 0)
			return -1;
		(void)unlink(path);
		/* and the directories of the file, as far as they are empty */
		for (dir = dirname(path); strlen(dir) > strlen(top);
		     dir = dirname(dir)) {
			if (rmdir(dir) < 0)
				break;
		}
	}
	if (rmdir(top) < 0 && errno != ENOENT) {
		ERR(sh, "Could not remove %s.", top);
		return -1;
	}
	return 0;
}

/* The policy loader takes the highest version of the kernel policy that it
 * finds in the policy directory.  A file there with a higher version than
 * the policy that the commit installs is left from commits made before
 * policy-version was lowered, and would be loaded instead of that policy.
 * Note in @prev the versions of these files, which the commit keeps like
 * the files that it replaces and then removes from the policy directory,
 * see semanage_remove_higher_policies().  Lower versions and other names
 * are left alone, and so is what is neither a file nor a symbolic link.
 * No file is noted if the policy to install does not have the version of
 * the name that it is installed under: the file with the higher version
 * may then be the one that can be loaded.
 *
 * Returns 0 on success.  Returns -1 if the version of the policy to install
 * could not be read, or if the directory could not be read to its end: not
 * telling is not a reason to leave such a file in the way.
 */
static int semanage_find_higher_policies(semanage_handle_t *sh,
					 const bool *exists,
					 struct semanage_prev *prev)
{
	const char *src =
		semanage_final_path(SEMANAGE_FINAL_TMP, SEMANAGE_KERNEL);
	char policy_dir[PATH_MAX];
	const char *name;
	size_t prefix_len;
	unsigned long installed, value;
	unsigned int image;
	struct dirent *entry;
	struct stat sb;
	DIR *dir;
	int status = -1;

	prev->num_higher = 0;
	if (!exists[SEMANAGE_KERNEL])
		return 0;
	if (semanage_kernel_policy_name(sh, policy_dir, sizeof(policy_dir),
					&name, &prefix_len, &installed) < 0)
		return -1;
	if (semanage_policy_file_version(src, &image) != 0) {
		ERR(sh, "Could not read the policy version of %s.", src);
		return -1;
	}
	if (image != installed)
		return 0;

	dir = opendir(policy_dir);
	if (dir == NULL) {
		/* the first policy of the store */
		if (errno == ENOENT)
			return 0;
		ERR(sh, "Could not open directory %s.", policy_dir);
		return -1;
	}
	for (;;) {
		/* the end of the directory or an error */
		errno = 0;
		entry = readdir(dir);
		if (entry == NULL) {
			if (errno == 0)
				status = 0;
			else
				ERR(sh, "Could not read directory %s.",
				    policy_dir);
			break;
		}
		if (!semanage_is_kernel_policy(entry->d_name, name, prefix_len,
					       &value) ||
		    value <= installed)
			continue;
		if (fstatat(dirfd(dir), entry->d_name, &sb,
			    AT_SYMLINK_NOFOLLOW) < 0) {
			ERR(sh, "Could not stat %s/%s.", policy_dir,
			    entry->d_name);
			break;
		}
		if (!S_ISREG(sb.st_mode) && !S_ISLNK(sb.st_mode))
			continue;
		if (prev->num_higher == SEMANAGE_FINAL_PREV_HIGHER) {
			errno = EMFILE;
			ERR(sh,
			    "Too many kernel policies with a higher version than %lu in %s.",
			    installed, policy_dir);
			break;
		}
		prev->higher[prev->num_higher++] = value;
	}
	closedir(dir);
	return status;
}

/* Remove the kernel policies with a higher version that @prev names from
 * the policy directory.  They are kept, see semanage_save_final(), and are
 * put back with the other files if the commit fails.  Returns 0 on success,
 * -1 on error.
 */
static int semanage_remove_higher_policies(semanage_handle_t *sh,
					   const struct semanage_prev *prev)
{
	const char *toplevel = semanage_final_path(SEMANAGE_FINAL_SELINUX,
						   SEMANAGE_FINAL_TOPLEVEL);
	char suffix[PATH_MAX];
	char path[PATH_MAX];
	unsigned int j;
	int n;

	for (j = 0; j < prev->num_higher; j++) {
		if (semanage_higher_suffix(sh, prev->higher[j], suffix,
					   sizeof(suffix)) < 0)
			return -1;
		n = snprintf(path, sizeof(path), "%s%s", toplevel, suffix);
		if (n < 0 || (size_t)n >= sizeof(path)) {
			errno = ENAMETOOLONG;
			ERR(sh, "Unable to compose the final paths.");
			return -1;
		}
		if (unlink(path) < 0 && errno != ENOENT) {
			ERR(sh, "Could not remove %s.", path);
			return -1;
		}
	}
	return 0;
}

/* Keep the installed file @dst as @suffix in the directory of the kept
 * files: the file itself, not what a symbolic link leads to.  Return 0 on
 * success, -1 on error.
 */
static int semanage_keep_final(semanage_handle_t *sh, const char *dst,
			       const char *suffix)
{
	char path[PATH_MAX];
	char fn[PATH_MAX];

	if (semanage_prev_path(sh, suffix, path, sizeof(path)) < 0)
		return -1;
	strcpy(fn, path);
	if (semanage_prev_mkpath(sh, dirname(fn)) < 0)
		return -1;
	if (linkat(AT_FDCWD, dst, AT_FDCWD, path, 0) < 0) {
		ERR(sh, "Could not keep %s as %s.", dst, path);
		return -1;
	}
	return 0;
}

static int semanage_restore_final(semanage_handle_t *sh,
				  const struct semanage_prev *prev, bool load);

/* Keep the installed version of every file that the commit installs, to
 * undo an install that fails: a link to the file, or a note that there is
 * none.  The kernel policies with a higher version than the one that the
 * commit installs are kept as well, as the install removes them.  @exists
 * tells which files the commit has, see semanage_scan_final_tmp().  @old is
 * the commit number of the store before this commit, and @new the one that
 * the store gets with it.  What is kept is noted in @prev, and in the
 * record before anything is changed.  @loads tells whether the caller has
 * the policy loaded, see semanage_install_sandbox().  Return 0 on success,
 * -1 on error.
 */
static int semanage_save_final(semanage_handle_t *sh, const bool *exists,
			       int old, int new, bool loads,
			       struct semanage_prev *prev)
{
	const char *toplevel = semanage_final_path(SEMANAGE_FINAL_SELINUX,
						   SEMANAGE_FINAL_TOPLEVEL);
	const char *dst;
	struct stat sb;
	char path[PATH_MAX];
	char suffix[PATH_MAX];
	unsigned int j;
	int i, n;
	/* semanage_recover_final() has put back what a commit had left when
	 * the transaction began, or the transaction did not begin.  If only
	 * reloading the previous policy failed, the files have been restored
	 * and their record is still there: this commit continues from them,
	 * and the policy that it installs is the next one to load.  Check
	 * the files once more, without reloading.
	 *
	 * The record goes with that, and with it the only word of the load
	 * that is still to be made.  This commit need not make it: it may
	 * have no policy to load, or fail before it has a record of its
	 * own.  Note the load before the record goes, unless the caller
	 * has turned it off: no load is left to be made then. */
	switch (semanage_prev_read(sh, prev)) {
	case 0:
		break;
	case 1:
		if (loads && semanage_prev_loads(sh, prev) &&
		    semanage_reload_note(sh) < 0)
			return -1;
		if (semanage_restore_final(sh, prev, false) == 0)
			break;
		errno = EBUSY;
		ERR(sh,
		    "The files that were installed before a commit that failed are still to be put back.");
		return -1;
	default:
		return -1;
	}
	if (!loads && semanage_reload_done(sh) < 0)
		return -1;
	if (semanage_forget_final(sh) < 0)
		return -1;

	memset(prev, 0, sizeof(*prev));
	prev->old = old;
	prev->new = new;
	prev->kernel = semanage_kernel_suffix_version();
	if (semanage_find_higher_policies(sh, exists, prev) < 0)
		return -1;
	for (i = 1; i < SEMANAGE_FINAL_PATH_NUM; i++) {
		dst = semanage_final_path(SEMANAGE_FINAL_SELINUX, i);

		/* as semanage_install_final_tmp() has it */
		if (!exists[i] || (sh->conf->disable_genhomedircon &&
				   i == SEMANAGE_FC_HOMEDIRS))
			continue;

		if (lstat(dst, &sb) != 0) {
			if (errno != ENOENT) {
				ERR(sh, "Could not stat %s.", dst);
				goto err;
			}
			prev->file[i] = PREV_ABSENT;
			continue;
		}
		if (semanage_keep_final(sh, dst, semanage_final_suffix[i]) < 0)
			goto err;
		prev->file[i] = PREV_KEPT;
	}
	for (j = 0; j < prev->num_higher; j++) {
		if (semanage_higher_suffix(sh, prev->higher[j], suffix,
					   sizeof(suffix)) < 0)
			goto err;
		n = snprintf(path, sizeof(path), "%s%s", toplevel, suffix);
		if (n < 0 || (size_t)n >= sizeof(path)) {
			errno = ENAMETOOLONG;
			ERR(sh, "Unable to compose the final paths.");
			goto err;
		}
		if (semanage_keep_final(sh, path, suffix) < 0)
			goto err;
	}

	/* the files count from here on */
	if (semanage_prev_path(sh, "", path, sizeof(path)) < 0 ||
	    semanage_prev_mkpath(sh, path) < 0 ||
	    semanage_prev_write(sh, prev) < 0)
		goto err;
	return 0;

err:
	(void)semanage_forget_final(sh);
	return -1;
}

/* Tell whether what is kept as @suffix can be put back: a file or a
 * symbolic link, as it was kept.
 */
static bool semanage_kept_final(semanage_handle_t *sh, const char *suffix)
{
	char path[PATH_MAX];
	struct stat kept;

	if (semanage_prev_path(sh, suffix, path, sizeof(path)) < 0)
		return false;
	if (lstat(path, &kept) < 0 ||
	    (!S_ISREG(kept.st_mode) && !S_ISLNK(kept.st_mode))) {
		ERR(sh,
		    "%s is not the file that was installed before the commit that failed.",
		    path);
		return false;
	}
	return true;
}

/* Give the file that is kept as @suffix its place among the installed files
 * again.  Return 0 on success, -1 on error.
 */
static int semanage_put_back_final(semanage_handle_t *sh, const char *suffix)
{
	char dst[PATH_MAX];
	char path[PATH_MAX];
	char tmp[PATH_MAX];
	struct stat kept, sb;
	int n;

	n = snprintf(dst, sizeof(dst), "%s%s",
		     semanage_final_path(SEMANAGE_FINAL_SELINUX,
					 SEMANAGE_FINAL_TOPLEVEL),
		     suffix);
	if (n < 0 || (size_t)n >= sizeof(dst) ||
	    semanage_prev_path(sh, SEMANAGE_FINAL_PREV_LINK, tmp, sizeof(tmp)) <
		    0 ||
	    semanage_prev_path(sh, suffix, path, sizeof(path)) < 0 ||
	    lstat(path, &kept) < 0) {
		ERR(sh, "Could not put %s back.", dst);
		return -1;
	}
	/* the commit did not get as far as this file */
	if (lstat(dst, &sb) == 0 && sb.st_dev == kept.st_dev &&
	    sb.st_ino == kept.st_ino)
		return 0;
	/* By another link to the kept file, which stays where it is until
	 * all files are back: this can be done again.  The link is made in
	 * the directory of the kept files, where every name is one of this
	 * library: beside the installed file it would take the place of
	 * whatever has its name there. */
	if ((unlink(tmp) < 0 && errno != ENOENT) ||
	    linkat(AT_FDCWD, path, AT_FDCWD, tmp, 0) < 0) {
		ERR(sh, "Could not put %s back as %s.", path, dst);
		return -1;
	}
	if (rename(tmp, dst) < 0) {
		ERR(sh, "Could not put %s back as %s.", path, dst);
		(void)unlink(tmp);
		return -1;
	}
	return 0;
}

/* Put back the installed files that semanage_save_final() has kept for a
 * commit that failed, and remove those that the commit has added, when the
 * active store is the one of before the commit again.  A file that the
 * commit did not install is left alone.  The kernel policies with a higher
 * version that the commit has removed are put back as well.  The policy is
 * loaded if it is one of these files and if every file is the one of
 * before: a handle that does not load the policy puts the files back
 * without it, which is all that a commit of its own does.  So does a
 * caller that has another policy to load, without @load.
 *
 * Return 0 if the installed files are those of before the commit, the
 * policy was loaded as before, and the kept files and their record were
 * removed.  Return 1 if the installed files are those of before and only
 * the policy could not be loaded, and -1 otherwise.  The kept files and
 * the record stay in both cases, and no file is put back at all if one that
 * the record names is missing or is neither a file nor a symbolic link:
 * whether a file that has its name is the one of before cannot be told
 * without it.
 */
static int semanage_restore_final(semanage_handle_t *sh,
				  const struct semanage_prev *prev, bool load)
{
	const char *toplevel = semanage_final_path(SEMANAGE_FINAL_SELINUX,
						   SEMANAGE_FINAL_TOPLEVEL);
	char dst[PATH_MAX];
	char suffix[PATH_MAX];
	unsigned int j;
	int i, n, status = 0;

	/* every file has to be known before any of them is touched */
	for (i = 1; i < SEMANAGE_FINAL_PATH_NUM; i++) {
		if (prev->file[i] == PREV_KEPT &&
		    (semanage_prev_suffix(sh, prev, i, suffix, sizeof(suffix)) <
			     0 ||
		     !semanage_kept_final(sh, suffix)))
			return -1;
	}
	for (j = 0; j < prev->num_higher; j++) {
		if (semanage_higher_suffix(sh, prev->higher[j], suffix,
					   sizeof(suffix)) < 0 ||
		    !semanage_kept_final(sh, suffix))
			return -1;
	}

	for (i = 1; i < SEMANAGE_FINAL_PATH_NUM; i++) {
		if (prev->file[i] == PREV_UNTOUCHED)
			continue;
		/* the name that the commit has installed the file by */
		if (semanage_prev_suffix(sh, prev, i, suffix, sizeof(suffix)) <
		    0) {
			status = -1;
			continue;
		}
		n = snprintf(dst, sizeof(dst), "%s%s", toplevel, suffix);
		if (n < 0 || (size_t)n >= sizeof(dst)) {
			errno = ENAMETOOLONG;
			ERR(sh, "Unable to compose the final paths.");
			status = -1;
		} else if (prev->file[i] == PREV_ABSENT) {
			/* dst didn't exist before the install */
			if (unlink(dst) < 0 && errno != ENOENT) {
				ERR(sh, "Could not remove %s.", dst);
				status = -1;
			}
		} else if (semanage_put_back_final(sh, suffix) < 0) {
			status = -1;
		}
	}
	for (j = 0; j < prev->num_higher; j++) {
		if (semanage_higher_suffix(sh, prev->higher[j], suffix,
					   sizeof(suffix)) < 0 ||
		    semanage_put_back_final(sh, suffix) < 0)
			status = -1;
	}

	/* One of the policies with a higher version is the one to load, or
	 * one that was not in the way of the commit, if its own policy has
	 * no file of before.  Every file is back when it is loaded: that it
	 * cannot be loaded is then all that is left, and the caller says
	 * so. */
	if (status == 0 && load && sh->do_reload &&
	    semanage_prev_loads(sh, prev) && semanage_load_final(sh) != 0)
		return 1;

	if (status == 0 && semanage_forget_final(sh) < 0)
		status = -1;
	return status;
}

/* Read the commit number in the file @name into @serial, 0 if it has none,
 * as semanage_direct_get_serial() has it.  Return 0 on success, 1 if the
 * file is not there, and -1 on error.
 */
static int semanage_read_serial(semanage_handle_t *sh, const char *name,
				int *serial)
{
	char buf[32];
	ssize_t len;
	int fd;

	*serial = 0;
	fd = open(name, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		if (errno == ENOENT)
			return 1;
		ERR(sh, "Could not open commit number file %s.", name);
		return -1;
	}
	len = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (len < 0) {
		ERR(sh, "Error while reading commit number from %s.", name);
		return -1;
	}
	buf[len] = '\0';
	if (sscanf(buf, "%d", serial) != 1) {
		*serial = 0;
	} else if (*serial < 0) {
		ERR(sh,
		    "Commit number file %s is corrupted; it should only contain a non-negative integer.",
		    name);
		return -1;
	}
	return 0;
}

/* Read the commit number of a store directory into @serial.  Return 0 on
 * success, 1 if the directory is not there, and -1 on error.
 */
static int semanage_store_serial(semanage_handle_t *sh,
				 enum semanage_store_defs store, int *serial)
{
	const char *dir = semanage_path(store, SEMANAGE_TOPLEVEL);
	struct stat sb;

	if (stat(dir, &sb) < 0) {
		if (errno == ENOENT)
			return 1;
		ERR(sh, "Could not stat directory %s.", dir);
		return -1;
	}
	/* a store without the file has no commit number */
	return semanage_read_serial(
		       sh, semanage_path(store, SEMANAGE_COMMIT_NUM_FILE),
		       serial) < 0 ?
		       -1 :
		       0;
}

/* Read into @serial the commit number that the first commit to the writable
 * store counts from, see semanage_direct_get_serial(): the one of the first
 * read-only store that has one.  Return 0 on success, 1 if there is none,
 * and -1 on error.
 */
static int semanage_ro_serial(semanage_handle_t *sh, int *serial)
{
	unsigned int i;
	int rc;

	for (i = 0; i < semanage_n_ro_roots; i++) {
		const char *name =
			semanage_ro_active_path(i, SEMANAGE_COMMIT_NUM_FILE);

		if (!name)
			continue;
		rc = semanage_read_serial(sh, name, serial);
		if (rc <= 0)
			return rc;
	}
	return 1;
}

/* Say in @text what is known of a store directory, for a message. */
static void semanage_describe_store(char *text, size_t size, int rc, int serial)
{
	if (rc > 0)
		snprintf(text, size, "is not there");
	else if (serial == 0)
		snprintf(text, size, "has no commit number");
	else
		snprintf(text, size, "has commit number %d", serial);
}

/* Write @serial as the commit number of a store directory, by a rename.
 * Return 0 on success, -1 on error.
 */
static int semanage_store_set_serial(semanage_handle_t *sh,
				     enum semanage_store_defs store, int serial)
{
	const char *name = semanage_path(store, SEMANAGE_COMMIT_NUM_FILE);
	char tmp[PATH_MAX];
	char buf[32];
	int fd, n;

	n = snprintf(tmp, sizeof(tmp), "%s.tmp", name);
	if (n < 0 || (size_t)n >= sizeof(tmp)) {
		errno = ENAMETOOLONG;
		ERR(sh, "Could not write commit number file %s.", name);
		return -1;
	}
	/* as semanage_commit_sandbox() writes it */
	memset(buf, 0, sizeof(buf));
	snprintf(buf, sizeof(buf), "%d", serial);
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
		  S_IRUSR | S_IWUSR);
	if (fd < 0) {
		ERR(sh, "Could not write commit number file %s.", name);
		return -1;
	}
	if (write_full(fd, buf, sizeof(buf)) < 0 || fsync(fd) < 0) {
		ERR(sh, "Could not write commit number file %s.", name);
		close(fd);
		(void)unlink(tmp);
		return -1;
	}
	if (close(fd) < 0 || rename(tmp, name) < 0) {
		ERR(sh, "Could not write commit number file %s.", name);
		(void)unlink(tmp);
		return -1;
	}
	return 0;
}

/* Make the store of before a commit that failed the active one again, if
 * the commit could not do that: the active store is then the one that was
 * not installed, or there is none but an empty one that was made since, and
 * the one of before is still where the commit has moved it.
 *
 * A store that was not installed has been the active one without the lock
 * that keeps the readers out, with the number of the commit.  A connection
 * that has read it then has its records under that number, and takes them
 * for current as long as the active store has it.  No store gets that
 * number again: the store of before is put back with the number after it,
 * which it is given before it is moved, so that this can be done again
 * from where it stopped.  The next commit counts from there.
 *
 * Return 0 if the active store is the one that the kept files belong to,
 * -1 if it is not or if that cannot be told.
 */
static int semanage_recover_store(semanage_handle_t *sh,
				  const struct semanage_prev *prev)
{
	const char *active = semanage_path(SEMANAGE_ACTIVE, SEMANAGE_TOPLEVEL);
	const char *backup =
		semanage_path(SEMANAGE_PREVIOUS, SEMANAGE_TOPLEVEL);
	const char *sandbox = semanage_path(SEMANAGE_TMP, SEMANAGE_TOPLEVEL);
	struct stat sb;
	char has[2][64];
	int rc, prc, rorc, serial = 0, previous = 0, ro = 0;
	/* the number that the store of before has in its directory */
	int old = prev->old;
	/* the number of a store that was put back as above */
	int after = prev->new < INT_MAX ? prev->new + 1 : -1;

	rc = semanage_store_serial(sh, SEMANAGE_ACTIVE, &serial);
	if (rc < 0)
		return -1;
	if (rc == 0 && serial != 0) {
		if (serial == prev->old || serial == after)
			return 0;
		if (serial != prev->new) {
			ERR(sh,
			    "%s has commit number %d, which is neither the one of before the commit that failed nor its own.",
			    active, serial);
			return -1;
		}
	}

	/* The active store is the one of the commit, or there is none, or it
	 * is a directory without a commit number.  Such a directory is the
	 * store of before a first commit, in its place, only if there is no
	 * other: semanage_create_store() makes an empty one where none is,
	 * and the store of before, with or without its new number, is then
	 * still where the commit has moved it. */
	prc = semanage_store_serial(sh, SEMANAGE_PREVIOUS, &previous);
	if (prc < 0)
		return -1;
	/* The record of 3.12.2 has the number that the commit counted from
	 * in the place of the one of the store.  They differ for the first
	 * commit to a writable store, which counts from the number of a
	 * read-only store while the writable store of before has none.  The
	 * commit that the record is of was that one if the store of before
	 * can only be one without a number, and the record has the number
	 * of the read-only store. */
	if (old != 0 && old < INT_MAX && prev->new == old + 1 &&
	    (prc > 0 ? rc == 0 && serial == 0 : previous == 0)) {
		rorc = semanage_ro_serial(sh, &ro);
		if (rorc < 0)
			return -1;
		if (rorc == 0 && ro == old)
			old = 0;
	}
	if (prc > 0 && rc == 0 && serial == 0 && old == 0)
		return 0;
	if (prc != 0 || (previous != old && previous != after)) {
		semanage_describe_store(has[0], sizeof(has[0]), rc, serial);
		semanage_describe_store(has[1], sizeof(has[1]), prc, previous);
		/* nothing has failed: what was found is not what was expected */
		errno = 0;
		ERR(sh,
		    "The commit that failed was to replace the store with commit number %d by the one with number %d.  %s %s and %s %s: neither is known to be the store of before.",
		    prev->old, prev->new, active, has[0], backup, has[1]);
		return -1;
	}
	if (rc == 0 && serial == prev->new && previous != after) {
		if (after < 0) {
			errno = EOVERFLOW;
			ERR(sh, "There is no commit number after %d.",
			    prev->new);
			return -1;
		}
		if (semanage_store_set_serial(sh, SEMANAGE_PREVIOUS, after) < 0)
			return -1;
	}
	if (rc == 0) {
		/* out of the way with the store that was not installed */
		if (lstat(sandbox, &sb) == 0) {
			if (semanage_remove_directory(sandbox) != 0) {
				ERR(sh, "Could not remove %s.", sandbox);
				return -1;
			}
		} else if (errno != ENOENT) {
			ERR(sh, "Could not stat directory %s.", sandbox);
			return -1;
		}
		if (semanage_rename(sh, active, sandbox) < 0) {
			ERR(sh, "Error while renaming %s back to %s.", active,
			    sandbox);
			return -1;
		}
	}
	if (semanage_rename(sh, backup, active) < 0) {
		ERR(sh, "Error while renaming %s back to %s.", backup, active);
		return -1;
	}
	return 0;
}

/* Called with the transaction lock, before anything of the transaction
 * reads the store or an installed file: undo what a commit that failed
 * could not undo itself.  The record of the kept files says that there was
 * one, see semanage_save_final(): its store is not the active one any
 * more, and the files that it has installed go.  Return 0 if the store and
 * the installed files are those of the last commit that was made, and -1
 * if they are not or if that cannot be told: the transaction must not
 * begin then.
 *
 * The previous policy is reloaded as well, if this handle reloads the
 * policy.  The transaction begins even if that reload fails, as it does
 * when the kernel refuses every load: the policy of its own commit is the
 * next one to load, or is not to be loaded at all, and callers such as
 * semodule -n only say so after the transaction has begun.  The record
 * stays until that commit, see semanage_save_final(), so that the next
 * transaction retries the reload if this one is not committed.
 *
 * A handle that does not reload the policy puts the store and the files
 * back without it, and nothing is left for the next transaction then.  Where
 * the caller has turned the reload off, as semodule -n does, it is told that
 * the policy of before was not loaded again.
 */
int semanage_recover_final(semanage_handle_t *sh)
{
	const char *top = semanage_final_path(SEMANAGE_FINAL_SELINUX,
					      SEMANAGE_FINAL_TOPLEVEL);
	struct semanage_prev prev;
	int status, pending, errsv;
	bool skipped = false;

	status = semanage_prev_read(sh, &prev);
	if (status < 0) {
		/* Nothing was put back, and what is to be done by hand goes
		 * by the lines of the record: that is not said for a record
		 * that cannot be read or that is none. */
		errsv = errno;
		errno = 0;
		ERR(sh,
		    "The record of the files that were installed in %s before a failed commit, %s%s%s, could not be read or is not valid.  Nothing has been restored, and a transaction cannot begin.  Keep the directory %s%s and all of its files as they are: they are needed to restore the installed files.  Do not restore files from a record that is not valid.",
		    top, top, SEMANAGE_FINAL_PREV, SEMANAGE_FINAL_PREV_RECORD,
		    top, SEMANAGE_FINAL_PREV);
		errno = errsv;
		return -1;
	}
	if (status > 0) {
		status = semanage_get_active_lock(sh);
		if (status == 0) {
			status = semanage_recover_store(sh, &prev);
			if (status == 0)
				status =
					semanage_restore_final(sh, &prev, true);
			semanage_release_active_lock(sh);
		}
		/* There was a policy to load again, and it was left out only
		 * because the caller has turned that off: a handle loads no
		 * policy by default where SELinux is disabled, and never the
		 * one of another store. */
		if (status == 0 && !sh->do_reload &&
		    semanage_prev_loads(sh, &prev)) {
			errsv = errno;
			skipped = is_selinux_enabled() > 0 &&
				  semanage_final_is_loaded(sh) > 0;
			errno = errsv;
		}
	}
	if (status == 0) {
		/* No commit is left to be undone.  A load may still be: one
		 * that could not be made when the files were put back, and
		 * that the commit which took their record has not made
		 * either.  As with the record, a handle that does not load
		 * the policy leaves it out for good, and is told so. */
		pending = semanage_reload_pending(sh);
		if (pending < 0)
			return -1;
		if (pending > 0 && sh->do_reload) {
			if (semanage_load_final(sh) != 0)
				status = 1;
		} else if (pending > 0) {
			if (!skipped) {
				errsv = errno;
				skipped = is_selinux_enabled() > 0 &&
					  semanage_final_is_loaded(sh) > 0;
				errno = errsv;
			}
			if (semanage_reload_done(sh) < 0)
				return -1;
		}
	}
	if (skipped) {
		/* The commit that failed may have loaded its policy before
		 * it failed: the record does not tell. */
		errsv = errno;
		errno = 0;
		WARN(sh,
		     "An earlier commit failed.  The store and the installed files in %s have been restored to their state before that commit.  The previous policy was not reloaded, because this transaction does not reload the policy: if the failed commit had loaded its policy, that policy stays loaded until load_policy is run or the system is rebooted.",
		     top);
		errno = errsv;
	}
	if (status > 0) {
		/* The store and the files are back and only the policy of
		 * before is not loaded, as when the kernel refuses every
		 * load. */
		errsv = errno;
		errno = 0;
		WARN(sh,
		     "An earlier commit failed.  The store and the installed files in %s have been restored to their state before that commit, but the previous policy could not be reloaded.  Continuing with this transaction.  If the policy cannot be loaded at all, commit without reloading it, for example with semodule -n; the installed policy is then loaded by load_policy or at the next boot.",
		     top);
		errno = errsv;
		return 0;
	}
	if (status < 0) {
		ERR(sh,
		    "A commit has failed, and the store or the files that were installed in %s before it could not be put back.  The files are kept in %s%s.",
		    top, top, SEMANAGE_FINAL_PREV);
		/* What is left to do when that stays so.  The installed files
		 * can still be those of the commit that failed, and building
		 * the policy again makes only the ones that the store has:
		 * the path substitutions are not in it, and a file that the
		 * store of before does not have is left as it is.  To go on
		 * with that store, its files are put back as well. */
		errsv = errno;
		errno = 0;
		ERR(sh,
		    "If the next transaction fails in the same way, this can be fixed by hand.  The store to continue with must be the directory %s: if another directory is there, move it away first, then move the store to continue with there.  If you continue with the store from before the failed commit, restore its installed files as well: %s%s%s lists them by their paths relative to %s.  Move the files on its \"kept\" and \"higher\" lines there from %s%s (if mv says that they are the same file, that file is already restored), and remove the files on its \"absent\" lines.  Then remove %s%s and rebuild the policy with semodule -B, or with semodule -n -B if the policy cannot be loaded.",
		    semanage_path(SEMANAGE_ACTIVE, SEMANAGE_TOPLEVEL), top,
		    SEMANAGE_FINAL_PREV, SEMANAGE_FINAL_PREV_RECORD, top, top,
		    SEMANAGE_FINAL_PREV, top, SEMANAGE_FINAL_PREV);
		errno = errsv;
		return -1;
	}
	return 0;
}

/* Prepare the sandbox to be installed by making a backup of the
 * current active directory.  Then copy the sandbox to the active
 * directory.  Return the new commit number on success, negative
 * values on error. */
static int semanage_commit_sandbox(semanage_handle_t *sh, bool loads)
{
	int commit_number, fd, retval, before = 0;
	char write_buf[32];
	const char *commit_filename =
		semanage_path(SEMANAGE_TMP, SEMANAGE_COMMIT_NUM_FILE);
	ssize_t amount_written;
	const char *active = semanage_path(SEMANAGE_ACTIVE, SEMANAGE_TOPLEVEL);
	const char *backup =
		semanage_path(SEMANAGE_PREVIOUS, SEMANAGE_TOPLEVEL);
	const char *sandbox = semanage_path(SEMANAGE_TMP, SEMANAGE_TOPLEVEL);
	struct stat buf;
	struct selabel_handle *sehandle;
	struct semanage_prev prev;
	bool undo = false, installed, no_policy;
	bool final_exists[SEMANAGE_FINAL_PATH_NUM] = { false };

	/* look at the final files before anything is changed: an error
	 * here leaves the active store and the installed files alone */
	if (semanage_scan_final_tmp(sh, final_exists) < 0) {
		return -1;
	}

	/* nor is a policy installed that would not be the one to load */
	if (final_exists[SEMANAGE_KERNEL] &&
	    semanage_check_vendor_policies(sh) < 0) {
		return -1;
	}

	/* update the commit number */
	if ((commit_number = semanage_direct_get_serial(sh)) < 0) {
		return -1;
	}
	commit_number++;
	memset(write_buf, 0, sizeof(write_buf));
	snprintf(write_buf, sizeof(write_buf), "%d", commit_number);
	if ((fd = open(commit_filename,
		       O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
		       S_IRUSR | S_IWUSR)) == -1) {
		ERR(sh, "Could not open commit number file %s for writing.",
		    commit_filename);
		return -1;
	}
	amount_written = write_full(fd, write_buf, sizeof(write_buf));
	if (amount_written == -1) {
		ERR(sh, "Error while writing commit number to %s.",
		    commit_filename);
		close(fd);
		return -1;
	}
	if (close(fd) == -1 && errno != EINTR) {
		ERR(sh, "Error while closing commit number file %s.",
		    commit_filename);
		return -1;
	}

	/* sync changes in sandbox to filesystem */
	fd = open(sandbox, O_DIRECTORY | O_CLOEXEC);
	if (fd == -1) {
		ERR(sh, "Error while opening %s for syncfs().", sandbox);
		return -1;
	}
	if (syncfs(fd) == -1) {
		ERR(sh, "Error while syncing %s to filesystem.", sandbox);
		close(fd);
		return -1;
	}
	close(fd);

	retval = commit_number;

	/* The number that the active store has in its own directory, which
	 * is what tells it from the store of the commit when one of them
	 * has to be put back.  It is not always the number that the commit
	 * counts from: the first commit to a writable store continues from
	 * the number of a read-only store, see semanage_direct_get_serial(),
	 * and the writable store of before has none. */
	if (semanage_store_serial(sh, SEMANAGE_ACTIVE, &before) < 0) {
		return -1;
	}

	/* keep the installed files, to put them back if the install fails */
	if (semanage_save_final(sh, final_exists, before, commit_number, loads,
				&prev) < 0) {
		return -1;
	}
	/* Whether there is no policy to load again once the one of this
	 * commit is loaded.  It is noted here: the record is read again
	 * when the commit fails, and that need not work. */
	no_policy = !semanage_prev_loads(sh, &prev);
	if (semanage_get_active_lock(sh) < 0) {
		(void)semanage_forget_final(sh);
		return -1;
	}
	/* make the backup of the current active directory */
	if (stat(backup, &buf) == 0) {
		if (S_ISDIR(buf.st_mode) &&
		    semanage_remove_directory(backup) != 0) {
			ERR(sh, "Could not remove previous backup %s.", backup);
			retval = -1;
			goto cleanup;
		}
	} else if (errno != ENOENT) {
		ERR(sh, "Could not stat directory %s.", backup);
		retval = -1;
		goto cleanup;
	}

	if (semanage_rename(sh, active, backup) == -1) {
		ERR(sh, "Error while renaming %s to %s.", active, backup);
		retval = -1;
		goto cleanup;
	}

	/* clean up some files from the sandbox before install */
	/* remove homedir_template from sandbox */

	if (semanage_rename(sh, sandbox, active) == -1) {
		ERR(sh, "Error while renaming %s to %s.", sandbox, active);
		/* note that if an error occurs during the next
		 * function then the store will be left in an
		 * inconsistent state */
		if (semanage_rename(sh, backup, active) < 0) {
			ERR(sh,
			    "Error while renaming %s back to %s.  The next transaction tries again.",
			    backup, active);
			undo = true;
		}
		retval = -1;
		goto cleanup;
	}
	undo = true;
	/* The commit is made when the record of the kept files is removed,
	 * and not before: until then the store of before and its files are
	 * to be put back, here or by the next transaction. */
	installed = semanage_install_final_tmp(sh, final_exists, &prev) == 0;
	if (!installed || semanage_prev_discard(sh) != 0) {
		int errsv = errno, back = -1;
		if (semanage_rename(sh, active, sandbox) < 0)
			ERR(sh, "Error while renaming %s back to %s.", active,
			    sandbox);
		else if (semanage_rename(sh, backup, active) < 0)
			ERR(sh, "Error while renaming %s back to %s.", backup,
			    active);
		else if (semanage_prev_read(sh, &prev) == 1)
			back = semanage_restore_final(sh, &prev, true);
		if (back == 0)
			undo = false;
		else if (back > 0) {
			/* as when the kernel refuses every load: the error
			 * of the load is not what this message is about */
			errno = 0;
			ERR(sh,
			    "The store and the installed files in %s have been restored to their state before this commit, but the previous policy could not be reloaded.  The next transaction will try again.",
			    semanage_final_path(SEMANAGE_FINAL_SELINUX,
						SEMANAGE_FINAL_TOPLEVEL));
		} else
			ERR(sh,
			    "Could not put back the store and load all the files that were installed in %s before.  The next transaction tries again.",
			    semanage_final_path(SEMANAGE_FINAL_SELINUX,
						SEMANAGE_FINAL_TOPLEVEL));
		/* The policy of the commit was loaded and there is none to
		 * load in its place, now or in the next transaction: the
		 * one that is running is not the one that is installed, if
		 * one is.  That is so whether or not the files could be
		 * put back. */
		if (installed && sh->do_reload && no_policy)
			ERR(sh,
			    "The policy of the commit that failed may still be loaded: there was no policy in %s before it to load again.",
			    semanage_final_path(SEMANAGE_FINAL_SELINUX,
						SEMANAGE_FINAL_TOPLEVEL));
		errno = errsv;
		retval = -1;
		goto cleanup;
	}
	undo = false;
	/* the kept files are of no use any more */
	(void)semanage_forget_final(sh);

	/* The commit is made: the store, the installed files and the policy
	 * that is loaded are those of the transaction.  What is left of the
	 * store of before does not make it fail, and the next commit
	 * removes that before it changes anything. */
	if (!sh->conf->save_previous) {
		int errsv = errno;
		if (semanage_remove_directory(backup) != 0)
			WARN(sh,
			     "Could not delete previous directory %s.  The commit is made all the same.",
			     backup);
		errno = errsv;
	}

cleanup:
	/* Nothing was installed and the store is the one of before: the kept
	 * files are not needed, and a transaction that found their record
	 * would take the commit for one to undo. */
	if (retval < 0 && !undo)
		(void)semanage_forget_final(sh);
	semanage_release_active_lock(sh);

	if (sh->conf->relabel_store) {
		sehandle = selinux_restorecon_default_handle();
		selinux_restorecon_set_sehandle(sehandle);
	}
	return retval;
}

/* Takes the kernel policy in a sandbox, move it to the active
 * directory, copy it to the binary policy path, then load it.	Upon
 * error move the active directory back to the sandbox.	 This function
 * should be placed within a mutex lock to ensure that it runs
 * atomically.  @loads tells whether the caller of the commit has the
 * policy loaded: the handle may say otherwise for a commit that has no
 * policy to load.  Returns commit number on success, -1 on error.
 */
int semanage_install_sandbox(semanage_handle_t *sh, bool loads)
{
	int retval = -1, commit_num = -1;

	if (sh->conf->load_policy == NULL) {
		ERR(sh,
		    "No load_policy program specified in configuration file.");
		goto cleanup;
	}
	if (sh->conf->setfiles == NULL) {
		ERR(sh, "No setfiles program specified in configuration file.");
		goto cleanup;
	}

	if (sh->conf->sefcontext_compile == NULL) {
		ERR(sh,
		    "No sefcontext_compile program specified in configuration file.");
		goto cleanup;
	}

	if (semanage_validate_and_compile_fcontexts(sh) < 0)
		goto cleanup;

	if ((commit_num = semanage_commit_sandbox(sh, loads)) < 0) {
		retval = commit_num;
		goto cleanup;
	}

	retval = commit_num;

cleanup:
	return retval;
}

/********************* functions that manipulate lock *********************/

static int semanage_get_lock(semanage_handle_t *sh, const char *lock_name,
			     const char *lock_file)
{
	int fd;
	int left;

	fd = open(lock_file, O_RDWR | O_CREAT | O_CLOEXEC, S_IRUSR | S_IWUSR);
	if (fd == -1 && errno == ENOENT) {
		/*
		 * On a fresh writable store the <root>/<type>/ parent may
		 * not exist yet for a reader (writers create it in
		 * begintrans() via semanage_create_store()). Create it
		 * here so a pure read can still take the lock and
		 * serialize it against a concurrent commit.
		 */
		const char *root = semanage_files[SEMANAGE_ROOT];
		if (mkdir_recursive(root, 0755) == 0 &&
		    chmod(root, semanage_store_root_mode()) == 0)
			fd = open(lock_file, O_RDWR | O_CREAT | O_CLOEXEC,
				  S_IRUSR | S_IWUSR);
	}
	if (fd == -1) {
		ERR(sh, "Could not open direct %s at %s.", lock_name,
		    lock_file);
		return -1;
	}

	if (flock(fd, LOCK_EX | LOCK_NB) == 0)
		return fd;
	if (errno != EAGAIN && errno != EWOULDBLOCK)
		goto err;

	if (sh->timeout == 0) {
		ERR(sh, "Could not get direct %s at %s.", lock_name, lock_file);
		close(fd);
		return -1;
	}

	INFO(sh, "Waiting for semanage %s at %s (held by another process).",
	     lock_name, lock_file);

	if (sh->timeout < 0) {
		while (flock(fd, LOCK_EX) != 0) {
			if (errno != EINTR)
				goto err;
		}
		return fd;
	}

	for (left = sh->timeout; left > 0; left--) {
		const struct timespec ts = { 1, 0 };

		nanosleep(&ts, NULL);
		if (flock(fd, LOCK_EX | LOCK_NB) == 0)
			return fd;
		if (errno != EAGAIN && errno != EWOULDBLOCK)
			goto err;
	}

	ERR(sh, "Could not get direct %s at %s after %d seconds.", lock_name,
	    lock_file, sh->timeout);
	close(fd);
	return -1;
err:
	ERR(sh, "Error obtaining direct %s at %s.", lock_name, lock_file);
	close(fd);
	return -1;
}

/* Locking for the module store for transactions.  This is very basic
 * locking of the module store and doesn't do anything if the module
 * store is being manipulated with a program not using this library
 * (but the policy should prevent that).  Returns 0 on success, -1 if
 * it could not obtain a lock.
 */
int semanage_get_trans_lock(semanage_handle_t *sh)
{
	const char *lock_file = semanage_files[SEMANAGE_TRANS_LOCK];

	if (sh->u.direct.translock_file_fd >= 0)
		return 0;

	sh->u.direct.translock_file_fd =
		semanage_get_lock(sh, "transaction lock", lock_file);
	if (sh->u.direct.translock_file_fd >= 0) {
		return 0;
	} else {
		return -1;
	}
}

/* Locking for the module store for active store reading; this also includes
 * the file containing the commit number.  This is very basic locking
 * of the module store and doesn't do anything if the module store is
 * being manipulated with a program not using this library (but the
 * policy should prevent that).	 Returns 0 on success, -1 if it could
 * not obtain a lock.
 */
int semanage_get_active_lock(semanage_handle_t *sh)
{
	const char *lock_file = semanage_files[SEMANAGE_READ_LOCK];

	if (sh->u.direct.activelock_file_fd >= 0)
		return 0;

	sh->u.direct.activelock_file_fd =
		semanage_get_lock(sh, "read lock", lock_file);
	if (sh->u.direct.activelock_file_fd >= 0) {
		return 0;
	} else {
		return -1;
	}
}

/* Releases the transaction lock.  Does nothing if there was not one already
 * there. */
void semanage_release_trans_lock(semanage_handle_t *sh)
{
	int errsv = errno;
	if (sh->u.direct.translock_file_fd >= 0) {
		flock(sh->u.direct.translock_file_fd, LOCK_UN);
		close(sh->u.direct.translock_file_fd);
		sh->u.direct.translock_file_fd = -1;
	}
	errno = errsv;
}

/* Releases the read lock.  Does nothing if there was not one already
 * there. */
void semanage_release_active_lock(semanage_handle_t *sh)
{
	int errsv = errno;
	if (sh->u.direct.activelock_file_fd >= 0) {
		flock(sh->u.direct.activelock_file_fd, LOCK_UN);
		close(sh->u.direct.activelock_file_fd);
		sh->u.direct.activelock_file_fd = -1;
	}
	errno = errsv;
}

/* Read the current commit number from the commit number file which
 * the handle is pointing, resetting the file pointer afterwards.
 * Return it (a non-negative number), or -1 on error. */
int semanage_direct_get_serial(semanage_handle_t *sh)
{
	char buf[32];
	int fd, commit_number;
	ssize_t amount_read;
	const char *commit_filename;
	memset(buf, 0, sizeof(buf));

	if (sh->is_in_transaction) {
		commit_filename =
			semanage_path(SEMANAGE_TMP, SEMANAGE_COMMIT_NUM_FILE);
		/*
		 * The sandbox is a copy of the writable store, which has
		 * no commit number file before its first commit. Continue
		 * from the number that readers get from a read-only store
		 * rather than from 0, so that the first commit does not
		 * reuse a number they may have cached records under.
		 */
		if (access(commit_filename, F_OK) != 0 && errno == ENOENT)
			commit_filename = semanage_path_read(
				SEMANAGE_ACTIVE, SEMANAGE_COMMIT_NUM_FILE);
	} else {
		commit_filename = semanage_path_read(SEMANAGE_ACTIVE,
						     SEMANAGE_COMMIT_NUM_FILE);
	}

	if ((fd = open(commit_filename, O_RDONLY | O_CLOEXEC)) == -1) {
		if (errno == ENOENT) {
			/* the commit number file does not exist yet,
			 * so assume that the number is 0 */
			errno = 0;
			return 0;
		} else {
			ERR(sh, "Could not open commit number file %s.",
			    commit_filename);
			return -1;
		}
	}

	amount_read = read(fd, buf, sizeof(buf));
	if (amount_read == -1) {
		ERR(sh, "Error while reading commit number from %s.",
		    commit_filename);
		commit_number = -1;
	} else if (sscanf(buf, "%d", &commit_number) != 1) {
		/* if nothing was read, assume that the commit number is 0 */
		commit_number = 0;
	} else if (commit_number < 0) {
		/* read file ought never have negative values */
		ERR(sh,
		    "Commit number file %s is corrupted; it should only contain a non-negative integer.",
		    commit_filename);
		commit_number = -1;
	}

	close(fd);
	return commit_number;
}

/* HIGHER LEVEL COMMIT FUNCTIONS */

int semanage_load_files(semanage_handle_t *sh, cil_db_t *cildb,
			char **filenames, int numfiles)
{
	int i, retval;
	const char *filename;
	struct file_contents contents = {};

	for (i = 0; i < numfiles; i++) {
		filename = filenames[i];

		retval = map_compressed_file(sh, filename, &contents);
		if (retval < 0)
			return -1;

		retval = cil_add_file(cildb, filename, contents.data,
				      contents.len);
		unmap_compressed_file(&contents);

		if (retval != SEPOL_OK) {
			ERR(sh, "Error while reading from file %s.", filename);
			return -1;
		}
	}

	return 0;
}

/*
 * Expands the policy contained within *base
 */

/* The magic number that a binary kernel policy starts with */
#define SEMANAGE_POLICYDB_MAGIC 0xf97cff8cU

/**
 * Gets the policy version that a binary kernel policy was written for
 * from the head of its file: the magic number, the length of the
 * identifying string, that string and then the version, all numbers as 32
 * bit little endian.  Returns 0 and sets @vers, -1 if the file cannot be
 * read as such a policy.
 */
int semanage_policy_file_version(const char *path, unsigned int *vers)
{
	unsigned char buf[8];
	uint32_t len;
	int retval = -1;
	FILE *fp = fopen(path, "re");

	if (fp == NULL)
		return -1;
	if (fread(buf, 1, 8, fp) != 8)
		goto out;
	if ((buf[0] | (uint32_t)buf[1] << 8 | (uint32_t)buf[2] << 16 |
	     (uint32_t)buf[3] << 24) != SEMANAGE_POLICYDB_MAGIC)
		goto out;
	len = buf[4] | (uint32_t)buf[5] << 8 | (uint32_t)buf[6] << 16 |
	      (uint32_t)buf[7] << 24;
	if (len > 64 || fseek(fp, (long)len, SEEK_CUR) != 0)
		goto out;
	if (fread(buf, 1, 4, fp) != 4)
		goto out;
	*vers = buf[0] | (uint32_t)buf[1] << 8 | (uint32_t)buf[2] << 16 |
		(uint32_t)buf[3] << 24;
	retval = 0;
out:
	fclose(fp);
	return retval;
}

/**
 * Read the policy from the sandbox (linked or kernel)
 */
int semanage_read_policydb(semanage_handle_t *sh, sepol_policydb_t *in,
			   enum semanage_sandbox_defs file)
{
	int retval = STATUS_ERR;
	const char *kernel_filename = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *infile = NULL;

	if ((kernel_filename = semanage_path_read(SEMANAGE_ACTIVE, file)) ==
	    NULL) {
		goto cleanup;
	}
	if ((infile = fopen(kernel_filename, "re")) == NULL) {
		ERR(sh, "Could not open kernel policy %s for reading.",
		    kernel_filename);
		goto cleanup;
	}
	__fsetlocking(infile, FSETLOCKING_BYCALLER);
	if (sepol_policy_file_create(&pf)) {
		ERR(sh, "Out of memory!");
		goto cleanup;
	}
	sepol_policy_file_set_fp(pf, infile);
	sepol_policy_file_set_handle(pf, sh->sepolh);
	if (sepol_policydb_read(in, pf) == -1) {
		ERR(sh, "Error while reading kernel policy from %s.",
		    kernel_filename);
		goto cleanup;
	}
	retval = STATUS_SUCCESS;

cleanup:
	if (infile != NULL) {
		fclose(infile);
	}
	sepol_policy_file_free(pf);
	return retval;
}
/**
 * Writes the policy to the sandbox (linked or kernel)
 */
int semanage_write_policydb(semanage_handle_t *sh, sepol_policydb_t *out,
			    enum semanage_sandbox_defs file)
{
	int retval = STATUS_ERR;
	const char *kernel_filename = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *outfile = NULL;
	mode_t mask = umask(0077);

	if ((kernel_filename = semanage_path(SEMANAGE_TMP, file)) == NULL) {
		goto cleanup;
	}
	if ((outfile = fopen(kernel_filename, "wbe")) == NULL) {
		ERR(sh, "Could not open kernel policy %s for writing.",
		    kernel_filename);
		goto cleanup;
	}
	__fsetlocking(outfile, FSETLOCKING_BYCALLER);
	if (sepol_policy_file_create(&pf)) {
		ERR(sh, "Out of memory!");
		goto cleanup;
	}
	sepol_policy_file_set_fp(pf, outfile);
	sepol_policy_file_set_handle(pf, sh->sepolh);
	if (sepol_policydb_write(out, pf) == -1) {
		ERR(sh, "Error while writing kernel policy to %s.",
		    kernel_filename);
		goto cleanup;
	}
	retval = STATUS_SUCCESS;

cleanup:
	if (outfile != NULL) {
		if (fclose(outfile) != 0 && errno != EINTR) {
			retval = STATUS_ERR;
		}
	}
	umask(mask);
	sepol_policy_file_free(pf);
	return retval;
}

/* Execute the module verification programs for each source module.
 * Returns 0 if every verifier returned success, -1 on error.
 */
int semanage_verify_modules(semanage_handle_t *sh, char **module_filenames,
			    int num_modules)
{
	int i;
	semanage_conf_t *conf = sh->conf;
	if (conf->mod_prog == NULL) {
		return 0;
	}
	for (i = 0; i < num_modules; i++) {
		const char *module = module_filenames[i];
		external_prog_t *e;
		for (e = conf->mod_prog; e != NULL; e = e->next) {
			if (semanage_exec_prog(sh, e, module, "$<") != 0) {
				return -1;
			}
		}
	}
	return 0;
}

/* Execute the verification programs for the linked policy, which is
 * the kernel policy of the modules before the local changes are
 * applied.  Returns 0 if every verifier returned success, -1 on error.
 */
int semanage_verify_linked(semanage_handle_t *sh)
{
	external_prog_t *e;
	semanage_conf_t *conf = sh->conf;
	const char *linked_filename =
		semanage_path(SEMANAGE_TMP, SEMANAGE_LINKED);
	int retval = -1;
	if (conf->linked_prog == NULL) {
		return 0;
	}
	for (e = conf->linked_prog; e != NULL; e = e->next) {
		if (semanage_exec_prog(sh, e, linked_filename, "$<") != 0) {
			goto cleanup;
		}
	}
	retval = 0;
cleanup:
	return retval;
}

/* Execute each of the kernel verification programs.  Returns 0 if
 * every verifier returned success, -1 on error.
 */
int semanage_verify_kernel(semanage_handle_t *sh)
{
	int retval = -1;
	const char *kernel_filename =
		semanage_path(SEMANAGE_TMP, SEMANAGE_STORE_KERNEL);
	semanage_conf_t *conf = sh->conf;
	external_prog_t *e;
	if (conf->kernel_prog == NULL) {
		return 0;
	}
	for (e = conf->kernel_prog; e != NULL; e = e->next) {
		if (semanage_exec_prog(sh, e, kernel_filename, "$<") != 0) {
			goto cleanup;
		}
	}
	retval = 0;
cleanup:
	return retval;
}

/********************* functions that sort file contexts *********************/

/* Free the given node. */
static void semanage_fc_node_destroy(semanage_file_context_node_t *x)
{
	free(x->path);
	free(x->file_type);
	free(x->context);
	free(x);
}

/* Free the linked list of nodes starting at the given node. */
static void semanage_fc_node_list_destroy(semanage_file_context_node_t *x)
{
	semanage_file_context_node_t *temp;

	while (x) {
		temp = x;
		x = x->next;
		semanage_fc_node_destroy(temp);
	}
}

/* Free the linked list of buckets (and their node lists)
 * starting at the given bucket. */
static void semanage_fc_bucket_list_destroy(semanage_file_context_bucket_t *x)
{
	semanage_file_context_bucket_t *temp;

	while (x) {
		temp = x;
		x = x->next;
		semanage_fc_node_list_destroy(temp->data);
		free(temp);
	}
}

/* Compares two file contexts' regular expressions and returns:
 *    -1 if a is less specific than b
 *     0 if a and be are equally specific
 *     1 if a is more specific than b
 * The comparison is based on the following heuristics,
 *  in order from most important to least important, given a and b:
 *     If a is a regular expression and b is not,
 *      -> a is less specific than b.
 *     If a's stem length is shorter than b's stem length,
 *      -> a is less specific than b.
 *     If a's string length is shorter than b's string length,
 *      -> a is less specific than b.
 *     If a does not have a specified type and b does not,
 *      -> a is less specific than b.
 * FIXME: These heuristics are imperfect, but good enough for
 * now.  A proper comparison would determine which (if either)
 * regular expression is a subset of the other.
 */
static int semanage_fc_compare(const semanage_file_context_node_t *a,
			       const semanage_file_context_node_t *b)
{
	int a_has_meta = (a->meta >= 0);
	int b_has_meta = (b->meta >= 0);

	/* Check to see if either a or b are regexes
	 *  and the other isn't. */
	if (a_has_meta && !b_has_meta)
		return -1;
	if (b_has_meta && !a_has_meta)
		return 1;

	/* Check to see if either a or b have a shorter stem
	 *  length than the other. */
	if (a->meta < b->meta)
		return -1;
	if (b->meta < a->meta)
		return 1;

	/* Check to see if either a or b have a shorter string
	 *  length than the other. */
	if (a->effective_len < b->effective_len)
		return -1;
	if (b->effective_len < a->effective_len)
		return 1;

	/* Check to see if either a or b has a specified type
	 *  and the other doesn't. */
	if (!a->file_type && b->file_type)
		return -1;
	if (!b->file_type && a->file_type)
		return 1;

	/* If none of the above conditions were satisfied,
	 * then a and b are equally specific. */
	return 0;
}

/* Merges two sorted file context linked lists into a single sorted one.
 * The left list is assumed to represent nodes that came first in the original ordering.
 * The final sorted list is returned.
 */
static semanage_file_context_node_t *
semanage_fc_merge(semanage_file_context_node_t *left,
		  semanage_file_context_node_t *right)
{
	semanage_file_context_node_t *head;
	semanage_file_context_node_t *current;
	semanage_file_context_node_t *tail;

	if (!left)
		return right;

	if (!right)
		return left;

	if (semanage_fc_compare(left, right) == 1) {
		head = tail = right;
		right = right->next;
	} else {
		head = tail = left;
		left = left->next;
	}

	while (left && right) {
		/* if left was more specific than right,
		 * insert right before left.  Otherwise leave order alone. */
		if (semanage_fc_compare(left, right) == 1) {
			current = right;
			right = right->next;
		} else {
			current = left;
			left = left->next;
		}

		tail = tail->next = current;
	}

	tail->next = (left != NULL) ? left : right;

	return head;
}

/* Sorts file contexts from least specific to most specific.
 * A bucket linked list is passed in.  Upon completion,
 * there is only one bucket (pointed to by "main") that
 * contains a linked list of all the file contexts in sorted order.
 * Explanation of the algorithm:
 *  This is a stable implementation of an iterative merge sort.
 *  Each bucket initially has a linked list of file contexts
 *   that are 1 node long.
 *  Each pass, buckets (and the nodes they contain) are merged
 *   two at time.
 *  Buckets are merged until there is only one bucket left,
 *   containing the list of file contexts, sorted.
 */
static void semanage_fc_merge_sort(semanage_file_context_bucket_t *main)
{
	semanage_file_context_bucket_t *current;
	semanage_file_context_bucket_t *temp;

	/* Loop until "main" is the only bucket left.
	 * When we stop "main" contains the sorted list. */
	while (main->next) {
		current = main;

		/* Merge buckets two-by-two.
		 * If there is an odd number of buckets, the last
		 * bucket will be left alone, which corresponds
		 * to the operation of merging it with an empty bucket. */
		while (current) {
			if (current->next) {
				current->data = semanage_fc_merge(
					current->data, current->next->data);
				temp = current->next;
				current->next = current->next->next;

				/* Free the (now empty) second bucket.
				 * (This does not touch the node list
				 * in the bucket because it has been
				 * shifted over to the first bucket. */
				free(temp);
			}
			current = current->next;
		}
	}
}

/* Compute the location of the first regular expression
 *   meta character in the path of the given node, if it exists.
 * On return:
 *     fc_node->meta = position of meta character, if it exists
 *			(-1 corresponds to no character)
 */
static void semanage_fc_find_meta(semanage_file_context_node_t *fc_node)
{
	int c = 0;
	int escape_chars = 0;

	fc_node->meta = -1;

	/* Note: this while loop has been adapted from
	 *  spec_hasMetaChars in matchpathcon.c from
	 *  libselinux-1.22. */
	while (fc_node->path[c] != '\0') {
		switch (fc_node->path[c]) {
		case '.':
		case '^':
		case '$':
		case '?':
		case '*':
		case '+':
		case '|':
		case '[':
		case '(':
		case '{':
			fc_node->meta = c - escape_chars;
			return;
		case '\\':
			/* If an escape character is found,
			 *  skip the next character. */
			c++;
			if (fc_node->path[c] == '\0')
				return;
			escape_chars++;
			break;
		}

		c++;
	}
}

/* Replicates strchr, but limits search to buf_len characters. */
static char *semanage_strnchr(const char *buf, size_t buf_len, char c)
{
	size_t idx = 0;

	if (buf == NULL)
		return NULL;
	if (buf_len <= 0)
		return NULL;

	while (idx < buf_len) {
		if (buf[idx] == c)
			return (char *)buf + idx;
		idx++;
	}

	return NULL;
}

/* Returns a pointer to the end of line character in the given buffer.
 * Used in the context of a file context char buffer that we will be
 * parsing and sorting.
 */
static char *semanage_get_line_end(const char *buf, size_t buf_len)
{
	char *line_end = NULL;

	if (buf == NULL)
		return NULL;
	if (buf_len <= 0)
		return NULL;

	line_end = semanage_strnchr(buf, buf_len, '\n');
	if (!line_end)
		line_end = semanage_strnchr(buf, buf_len, '\r');
	if (!line_end)
		line_end = semanage_strnchr(buf, buf_len, EOF);

	return line_end;
}

/*  Entry function for sorting a set of file context lines.
 *  Returns 0 on success, -1 on failure.
 *  Allocates a buffer pointed to by sorted_buf that contains the sorted lines.
 *  sorted_buf_len is set to the size of this buffer.
 *  This buffer is guaranteed to have a final \0 character.
 *  This buffer must be released by the caller.
 */
int semanage_fc_sort(semanage_handle_t *sh, const char *buf, size_t buf_len,
		     char **sorted_buf, size_t *sorted_buf_len)
{
	size_t start, finish, regex_len, type_len, context_len;
	size_t line_len, buf_remainder, i;
	ssize_t sanity_check;
	const char *line_buf, *line_end;
	char *sorted_buf_pos;
	int escape_chars, just_saw_escape;

	semanage_file_context_node_t *temp;
	semanage_file_context_node_t *head;
	semanage_file_context_node_t *current;
	semanage_file_context_bucket_t *main;
	semanage_file_context_bucket_t *bcurrent;

	if (sh == NULL) {
		return -1;
	}
	if (buf == NULL) {
		ERR(sh, "Received NULL buffer.");
		return -1;
	}
	if (buf_len <= 0) {
		ERR(sh, "Received buffer of length 0.");
		return -1;
	}

	/* Initialize the head of the linked list
	 * that will contain a node for each file context line. */
	head = current = (semanage_file_context_node_t *)calloc(
		1, sizeof(semanage_file_context_node_t));
	if (!head) {
		ERR(sh, "Failure allocating memory.");
		return -1;
	}

	/* Parse the char buffer into a semanage_file_context_node_t linked list. */
	line_buf = buf;
	buf_remainder = buf_len;
	while (buf_remainder) {
		/* Match the LF-delimited records read by getline(). */
		line_end = memchr(line_buf, '\n', buf_remainder);
		if (!line_end)
			line_end = line_buf + (buf_remainder - 1);
		line_len = line_end - line_buf + 1;
		sanity_check = buf_remainder - line_len;
		buf_remainder = buf_remainder - line_len;

		if (sanity_check < 0) {
			ERR(sh, "Failure parsing file context buffer.");
			semanage_fc_node_list_destroy(head);
			return -1;
		}

		if (line_len == 0 || line_len == 1) {
			line_buf = line_end + 1;
			continue;
		}

		/* Skip the whitespace at the front of the line. */
		for (i = 0; i < line_len; i++) {
			if (!isspace((unsigned char)line_buf[i]))
				break;
		}

		/* Check for a blank line. */
		if (i >= line_len) {
			line_buf = line_end + 1;
			continue;
		}

		/* Check if the line is a comment. */
		if (line_buf[i] == '#') {
			line_buf = line_end + 1;
			continue;
		}

		/* Allocate a new node. */
		temp = (semanage_file_context_node_t *)calloc(
			1, sizeof(semanage_file_context_node_t));
		if (!temp) {
			ERR(sh, "Failure allocating memory.");
			semanage_fc_node_list_destroy(head);
			return -1;
		}
		temp->next = NULL;

		/* Extract the regular expression from the line. */
		escape_chars = 0;
		just_saw_escape = 0;
		start = i;
		while (i < line_len && (!isspace((unsigned char)line_buf[i]))) {
			if (line_buf[i] == '\\') {
				if (!just_saw_escape) {
					escape_chars++;
					just_saw_escape = 1;
				} else {
					/* We're looking at an escaped
					   escape. Reset our flag. */
					just_saw_escape = 0;
				}
			} else {
				just_saw_escape = 0;
			}
			i++;
		}
		finish = i;
		regex_len = finish - start;

		if (regex_len == 0) {
			ERR(sh,
			    "WARNING: semanage_fc_sort: Regex of length 0.");
			semanage_fc_node_destroy(temp);
			line_buf = line_end + 1;
			continue;
		}

		temp->path = strndup(&line_buf[start], regex_len);
		if (!temp->path) {
			ERR(sh, "Failure allocating memory.");
			semanage_fc_node_destroy(temp);
			semanage_fc_node_list_destroy(head);
			return -1;
		}

		/* Skip the whitespace after the regular expression. */
		for (; i < line_len; i++) {
			if (!isspace((unsigned char)line_buf[i]))
				break;
		}
		if (i == line_len) {
			ERR(sh,
			    "WARNING: semanage_fc_sort: Incomplete context. %s",
			    temp->path);
			semanage_fc_node_destroy(temp);
			line_buf = line_end + 1;
			continue;
		}

		/* Extract the inode type from the line (if it exists). */
		if (line_buf[i] == '-') {
			type_len = 2; /* defined as '--', '-d', '-f', etc. */

			if (i + type_len >= line_len) {
				ERR(sh,
				    "WARNING: semanage_fc_sort: Incomplete context. %s",
				    temp->path);
				semanage_fc_node_destroy(temp);
				line_buf = line_end + 1;
				continue;
			}

			/* Record the inode type. */
			temp->file_type = strndup(&line_buf[i], type_len);
			if (!temp->file_type) {
				ERR(sh, "Failure allocating memory.");
				semanage_fc_node_destroy(temp);
				semanage_fc_node_list_destroy(head);
				return -1;
			}

			i += type_len;

			/* Skip the whitespace after the type. */
			for (; i < line_len; i++) {
				if (!isspace((unsigned char)line_buf[i]))
					break;
			}
			if (i == line_len) {
				ERR(sh,
				    "WARNING: semanage_fc_sort: Incomplete context. %s",
				    temp->path);
				semanage_fc_node_destroy(temp);
				line_buf = line_end + 1;
				continue;
			}
		} else {
			type_len =
				0; /* inode type did not exist in the file context */
		}

		/* Extract the context from the line. */
		start = i;
		while (i < line_len && (!isspace((unsigned char)line_buf[i])))
			i++;
		finish = i;
		context_len = finish - start;

		temp->context = strndup(&line_buf[start], context_len);
		if (!temp->context) {
			ERR(sh, "Failure allocating memory.");
			semanage_fc_node_destroy(temp);
			semanage_fc_node_list_destroy(head);
			return -1;
		}

		/* Initialize the data about the file context. */
		temp->path_len = regex_len;
		temp->effective_len = regex_len - escape_chars;
		temp->type_len = type_len;
		temp->context_len = context_len;
		semanage_fc_find_meta(temp);

		/* Add this node to the end of the linked list. */
		current->next = temp;
		current = current->next;

		line_buf = line_end + 1;
	}

	/* Create the bucket linked list from the node linked list. */
	current = head->next;
	bcurrent = main = (semanage_file_context_bucket_t *)calloc(
		1, sizeof(semanage_file_context_bucket_t));
	if (!main) {
		ERR(sh, "Failure allocating memory.");
		semanage_fc_node_list_destroy(head);
		return -1;
	}

	/* Free the head node, as it is no longer used. */
	semanage_fc_node_destroy(head);
	head = NULL;

	/* Place each node into a bucket. */
	while (current) {
		bcurrent->data = current;
		current = current->next;

		/* Detach the node in the bucket from the old list. */
		bcurrent->data->next = NULL;

		/* If we need another bucket, add one to the end. */
		if (current) {
			bcurrent->next =
				(semanage_file_context_bucket_t *)calloc(
					1,
					sizeof(semanage_file_context_bucket_t));
			if (!(bcurrent->next)) {
				ERR(sh, "Failure allocating memory.");
				semanage_fc_bucket_list_destroy(main);
				return -1;
			}

			bcurrent = bcurrent->next;
		}
	}

	/* Sort the bucket list. */
	semanage_fc_merge_sort(main);

	/* First, calculate how much space we'll need for
	 * the newly sorted block of data.  (We don't just
	 * use buf_len for this because we have extracted
	 * comments and whitespace.) */
	i = 0;
	current = main->data;
	while (current) {
		i += current->path_len + 1; /* +1 for a tab */
		if (current->file_type) {
			i += current->type_len + 1; /* +1 for a tab */
		}
		i += current->context_len + 1; /* +1 for a newline */
		current = current->next;
	}
	i = i + 1; /* +1 for trailing \0 */

	/* Allocate the buffer for the sorted list. */
	*sorted_buf = calloc(i, sizeof(char));
	if (!*sorted_buf) {
		ERR(sh, "Failure allocating memory.");
		semanage_fc_bucket_list_destroy(main);
		return -1;
	}
	*sorted_buf_len = i;

	/* Output the sorted semanage_file_context linked list to the char buffer. */
	sorted_buf_pos = *sorted_buf;
	current = main->data;
	while (current) {
		/* Output the path. */
		i = current->path_len + 1; /* +1 for tab */
		snprintf(sorted_buf_pos, i + 1, "%s\t", current->path);
		sorted_buf_pos = sorted_buf_pos + i;

		/* Output the type, if there is one. */
		if (current->file_type) {
			i = strlen(current->file_type) + 1; /* +1 for tab */
			snprintf(sorted_buf_pos, i + 1, "%s\t",
				 current->file_type);
			sorted_buf_pos = sorted_buf_pos + i;
		}

		/* Output the context. */
		i = strlen(current->context) + 1; /* +1 for newline */
		snprintf(sorted_buf_pos, i + 1, "%s\n", current->context);
		sorted_buf_pos = sorted_buf_pos + i;

		current = current->next;
	}

	/* Clean up. */
	semanage_fc_bucket_list_destroy(main);

	/* Sanity check. */
	sorted_buf_pos++;
	if ((sorted_buf_pos - *sorted_buf) != (ssize_t)*sorted_buf_len) {
		ERR(sh, "Failure writing sorted buffer.");
		free(*sorted_buf);
		*sorted_buf = NULL;
		return -1;
	}

	return 0;
}

/********************* functions that sort netfilter contexts *********************/
#define NC_SORT_NAMES { "pre", "base", "module", "local", "post" }
#define NC_SORT_NAMES_LEN { 3, 4, 6, 5, 4 }
#define NC_SORT_NEL 5
static void semanage_nc_destroy_ruletab(
	semanage_netfilter_context_node_t *ruletab[NC_SORT_NEL][2])
{
	semanage_netfilter_context_node_t *curr, *next;
	int i;

	for (i = 0; i < NC_SORT_NEL; i++) {
		for (curr = ruletab[i][0]; curr != NULL; curr = next) {
			next = curr->next;
			free(curr->rule);
			free(curr);
		}
	}
}

/*  Entry function for sorting a set of netfilter context lines.
 *  Returns 0 on success, -1 on failure.
 *  Allocates a buffer pointed to by sorted_buf that contains the sorted lines.
 *  sorted_buf_len is set to the size of this buffer.
 *  This buffer is guaranteed to have a final \0 character.
 *  This buffer must be released by the caller.
 */
int semanage_nc_sort(semanage_handle_t *sh, const char *buf, size_t buf_len,
		     char **sorted_buf, size_t *sorted_buf_len)
{
	/* parsing bits */
	const char *priority_names[] = NC_SORT_NAMES;
	const size_t priority_names_len[] = NC_SORT_NAMES_LEN;
	size_t line_len, buf_remainder, i, offset;
	const char *line_buf, *line_end;

	/* ruletab bits */
	/* keep track of the head (index 0) and tail (index 1) with this array */
	semanage_netfilter_context_node_t *ruletab[NC_SORT_NEL][2];
	semanage_netfilter_context_node_t *curr, *node;
	int priority;

	/* sorted buffer bits */
	char *sorted_buf_pos;
	size_t count;

	/* initialize ruletab */
	memset(ruletab, 0,
	       NC_SORT_NEL * 2 * sizeof(semanage_netfilter_context_node_t *));

	/* while lines to be read */
	line_buf = buf;
	buf_remainder = buf_len;
	while ((line_end = semanage_get_line_end(line_buf, buf_remainder))) {
		line_len = line_end - line_buf + 1;
		buf_remainder = buf_remainder - line_len;

		if (line_len == 0 || line_len == 1) {
			line_buf = line_end + 1;
			continue;
		}

		/* Skip the whitespace at the front of the line. */
		for (i = 0; i < line_len; i++) {
			if (!isspace((unsigned char)line_buf[i]))
				break;
		}

		/* Check for a blank line. */
		if (i >= line_len) {
			line_buf = line_end + 1;
			continue;
		}

		/* Check if the line is a comment. */
		if (line_buf[i] == '#') {
			line_buf = line_end + 1;
			continue;
		}

		/* extract priority */
		priority = -1;
		offset = 0;
		for (i = 0; i < NC_SORT_NEL; i++) {
			if (strncmp(line_buf, priority_names[i],
				    priority_names_len[i]) == 0) {
				priority = i;
				offset = priority_names_len[i];
				break;
			}
		}

		if (priority < 0) {
			ERR(sh, "Netfilter context line missing priority.");
			semanage_nc_destroy_ruletab(ruletab);
			return -1;
		}

		/* skip over whitespace */
		for (; offset < line_len &&
		       isspace((unsigned char)line_buf[offset]);
		     offset++)
			;

		/* load rule into node */
		node = (semanage_netfilter_context_node_t *)malloc(
			sizeof(semanage_netfilter_context_node_t));
		if (!node) {
			ERR(sh, "Failure allocating memory.");
			semanage_nc_destroy_ruletab(ruletab);
			return -1;
		}

		node->rule = strndup(line_buf + offset, line_len - offset);
		node->rule_len = line_len - offset;
		node->next = NULL;

		if (!node->rule) {
			ERR(sh, "Failure allocating memory.");
			free(node);
			semanage_nc_destroy_ruletab(ruletab);
			return -1;
		}

		/* add node to rule table */
		if (ruletab[priority][0] && ruletab[priority][1]) {
			/* add to end of list, update tail pointer */
			ruletab[priority][1]->next = node;
			ruletab[priority][1] = node;
		} else {
			/* this list is empty, make head and tail point to the node */
			ruletab[priority][0] = ruletab[priority][1] = node;
		}

		line_buf = line_end + 1;
	}

	/* First, calculate how much space we'll need for
	 * the newly sorted block of data.  (We don't just
	 * use buf_len for this because we have extracted
	 * comments and whitespace.)  Start at 1 for trailing \0 */
	count = 1;
	for (i = 0; i < NC_SORT_NEL; i++)
		for (curr = ruletab[i][0]; curr != NULL; curr = curr->next)
			count += curr->rule_len;

	/* Allocate the buffer for the sorted list. */
	*sorted_buf = calloc(count, sizeof(char));
	if (!*sorted_buf) {
		ERR(sh, "Failure allocating memory.");
		semanage_nc_destroy_ruletab(ruletab);
		return -1;
	}
	*sorted_buf_len = count;

	/* write out rule buffer */
	sorted_buf_pos = *sorted_buf;
	for (i = 0; i < NC_SORT_NEL; i++) {
		for (curr = ruletab[i][0]; curr != NULL; curr = curr->next) {
			/* put rule into buffer */
			snprintf(sorted_buf_pos, curr->rule_len + 1, "%s\n",
				 curr->rule); /* +1 for newline */
			sorted_buf_pos = sorted_buf_pos + curr->rule_len;
		}
	}

	/* free ruletab */
	semanage_nc_destroy_ruletab(ruletab);

	return 0;
}

/* log_callback muting all logs */
static int __attribute__((format(printf, 2, 3)))
log_callback_mute(__attribute__((unused)) int type,
		  __attribute__((unused)) const char *fmt, ...)
{
	return 0;
}

/* Whether a path can be the name that its file has: one from the root
 * directory with no "." and no ".." on the way.  A path of another kind is
 * not what the file contexts are written for, wherever it leads. */
static bool semanage_path_is_plain(const char *path)
{
	if (*path != '/')
		return false;
	while (*path) {
		size_t len;

		path += strspn(path, "/");
		len = strcspn(path, "/");
		if (path[0] == '.' &&
		    (len == 1 || (len == 2 && path[1] == '.')))
			return false;
		path += len;
	}
	return true;
}

/* Make sure the file context and ownership of files in the policy
 * store does not change */
void semanage_setfiles(semanage_handle_t *sh, const char *path)
{
	struct stat sb;
	int fd;
	bool resolve = !semanage_path_is_plain(path);
	const unsigned int flags = SELINUX_RESTORECON_SET_SPECFILE_CTX |
				   SELINUX_RESTORECON_IGNORE_NOENTRY;

	union selinux_callback cb_orig = selinux_get_callback(SELINUX_CB_LOG);
	union selinux_callback cb = { .func_log = log_callback_mute };

	/* Mute all logs */
	selinux_set_callback(SELINUX_CB_LOG, cb);

	/* Fix the user and role portions of the context, ignore errors
	 * since this is not a critical operation. A directory on the way to
	 * the store or to the policy can be a symbolic link, which libselinux
	 * follows only if it is asked to. The file is then labeled as
	 * restorecon labels it, by the path of the place where it is.
	 *
	 * To follow them libselinux resolves the directory of each path it
	 * is given, one readlink() per directory on the way, and this is
	 * called for every file of the store. So ask for that only where
	 * it is needed. That is so for a path that is not plain, as the
	 * root or the store given by the caller can make it: libselinux
	 * looks up the path as it is spelled, finds no label for it or
	 * the label of another place, and neither is an error. A plain
	 * path is the place where the file is unless it has such a link,
	 * and with one libselinux fails. */
	if (resolve || selinux_restorecon(path, flags) < 0)
		(void)selinux_restorecon(path,
					 flags | SELINUX_RESTORECON_REALPATH);
	/* restore log_logging */
	selinux_set_callback(SELINUX_CB_LOG, cb_orig);
	/* Make sure "path" is owned by root */
	if ((geteuid() != 0 || getegid() != 0) &&
	    ((fd = open(path, O_RDONLY | O_CLOEXEC)) != -1)) {
		/* Skip files with the SUID or SGID bit set -- abuse protection */
		if ((fstat(fd, &sb) != -1) &&
		    !(S_ISREG(sb.st_mode) &&
		      (sb.st_mode & (S_ISUID | S_ISGID))) &&
		    (fchown(fd, 0, 0) == -1))
			ERR(sh,
			    "Warning! Could not set ownership of %s to root",
			    path);

		close(fd);
	}
}
