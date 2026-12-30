/* Author: Jason Tang	  <jtang@tresys.com>
 *         Christopher Ashworth <cashworth@tresys.com>
 *
 * Copyright (C) 2004-2006 Tresys Technology, LLC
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

#include <sepol/module.h>
#include <sepol/handle.h>
#include <sepol/cil/cil.h>
#include <selinux/selinux.h>

#include <assert.h>
#include <fcntl.h>
#include <libgen.h>
#include <poll.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <limits.h>
#include <errno.h>
#include <dirent.h>

#include "user_internal.h"
#include "seuser_internal.h"
#include "port_internal.h"
#include "ibpkey_internal.h"
#include "ibendport_internal.h"
#include "iface_internal.h"
#include "boolean_internal.h"
#include "fcontext_internal.h"
#include "node_internal.h"
#include "genhomedircon.h"

#include "debug.h"
#include "handle.h"
#include "compressed_file.h"
#include "modules.h"
#include "direct_api.h"
#include "semanage_store.h"
#include "database_policydb.h"
#include "policy.h"
#include "sha256.h"

#define PIPE_READ 0
#define PIPE_WRITE 1
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))

static void semanage_direct_destroy(semanage_handle_t *sh);
static int semanage_direct_disconnect(semanage_handle_t *sh);
static int semanage_direct_begintrans(semanage_handle_t *sh);
static int semanage_direct_commit(semanage_handle_t *sh);
static int semanage_direct_install(semanage_handle_t *sh, char *data,
				   size_t data_len, const char *module_name,
				   const char *lang_ext);
static int semanage_direct_install_file(semanage_handle_t *sh,
					const char *module_name);
static int semanage_direct_extract(semanage_handle_t *sh,
				   semanage_module_key_t *modkey,
				   int extract_cil, void **mapped_data,
				   size_t *data_len,
				   semanage_module_info_t **modinfo);
static int semanage_direct_remove(semanage_handle_t *sh, char *module_name);
static int semanage_direct_list(semanage_handle_t *sh,
				semanage_module_info_t **modinfo,
				int *num_modules);
static int semanage_direct_get_enabled(semanage_handle_t *sh,
				       const semanage_module_key_t *modkey,
				       int *enabled);
static int semanage_direct_set_enabled(semanage_handle_t *sh,
				       const semanage_module_key_t *modkey,
				       int enabled);

static int semanage_direct_get_module_info(semanage_handle_t *sh,
					   const semanage_module_key_t *modkey,
					   semanage_module_info_t **modinfo);

/* A vendor HLL cache has a regular writable CIL but no writable HLL
 * or language file. Missing metadata alone does not identify a cache.
 * It is an orphan when no read-only root has the module any more; a root
 * where that cannot be told fails the call, the module may still be there. */
static int orphan_cil_cache(semanage_handle_t *sh,
			    const semanage_module_info_t *modinfo)
{
	struct stat st;
	char path[PATH_MAX];
	unsigned int i;
	int ret;

	if (semanage_module_get_path(sh, modinfo, SEMANAGE_MODULE_PATH_LANG_EXT,
				     path, sizeof(path)) < 0)
		return -1;
	if (lstat(path, &st) == 0)
		return 0;
	if (errno != ENOENT)
		return -1;

	if (semanage_module_get_path(sh, modinfo, SEMANAGE_MODULE_PATH_HLL,
				     path, sizeof(path)) < 0)
		return -1;
	if (lstat(path, &st) == 0) {
		ERR(sh,
		    "Missing language for writable module %s at priority %u.",
		    modinfo->name, modinfo->priority);
		return -1;
	}
	if (errno != ENOENT)
		return -1;
	for (i = 0; i < semanage_ro_root_count(); i++) {
		ret = semanage_module_in_ro_root(sh, i, modinfo);
		if (ret != 0)
			return ret < 0 ? -1 : 0;
	}
	if (semanage_module_get_path(sh, modinfo, SEMANAGE_MODULE_PATH_CIL,
				     path, sizeof(path)) < 0)
		return -1;
	if (lstat(path, &st) < 0)
		return errno == ENOENT ? 0 : -1;
	return S_ISREG(st.st_mode);
}

static int semanage_direct_list_all(semanage_handle_t *sh,
				    semanage_module_info_t **modinfo,
				    int *num_modules);

static int semanage_direct_install_info(semanage_handle_t *sh,
					const semanage_module_info_t *modinfo,
					char *data, size_t data_len);

static int semanage_direct_remove_key(semanage_handle_t *sh,
				      const semanage_module_key_t *modkey);

static const struct semanage_policy_table direct_funcs = {
	.get_serial = semanage_direct_get_serial,
	.destroy = semanage_direct_destroy,
	.disconnect = semanage_direct_disconnect,
	.begin_trans = semanage_direct_begintrans,
	.commit = semanage_direct_commit,
	.install = semanage_direct_install,
	.extract = semanage_direct_extract,
	.install_file = semanage_direct_install_file,
	.remove = semanage_direct_remove,
	.list = semanage_direct_list,
	.get_enabled = semanage_direct_get_enabled,
	.set_enabled = semanage_direct_set_enabled,
	.get_module_info = semanage_direct_get_module_info,
	.list_all = semanage_direct_list_all,
	.install_info = semanage_direct_install_info,
	.remove_key = semanage_direct_remove_key,
};

int semanage_direct_is_managed(semanage_handle_t *sh)
{
	if (semanage_check_init(sh, sh->conf->store_root_path))
		goto err;

	if (semanage_access_check(sh) < 0)
		return 0;

	return 1;

err:
	ERR(sh, "could not check whether policy is managed");
	return STATUS_ERR;
}

/* Check that the module store exists, creating it if necessary.
 */
int semanage_direct_connect(semanage_handle_t *sh)
{
	const char *path;
	struct stat sb;

	if (semanage_check_init(sh, sh->conf->store_root_path))
		goto err;

	if (sh->create_store)
		if (semanage_create_store(sh, 1))
			goto err;

	sh->u.direct.translock_file_fd = -1;
	sh->u.direct.activelock_file_fd = -1;

	/* set up function pointers */
	sh->funcs = &direct_funcs;

	/* Object databases: local modifications */
	if (user_base_file_dbase_init(
		    sh,
		    semanage_path_read(SEMANAGE_ACTIVE,
				       SEMANAGE_USERS_BASE_LOCAL),
		    semanage_path(SEMANAGE_TMP, SEMANAGE_USERS_BASE_LOCAL),
		    semanage_user_base_dbase_local(sh)) < 0)
		goto err;

	if (user_extra_file_dbase_init(
		    sh,
		    semanage_path_read(SEMANAGE_ACTIVE,
				       SEMANAGE_USERS_EXTRA_LOCAL),
		    semanage_path(SEMANAGE_TMP, SEMANAGE_USERS_EXTRA_LOCAL),
		    semanage_user_extra_dbase_local(sh)) < 0)
		goto err;

	if (user_join_dbase_init(sh, semanage_user_base_dbase_local(sh),
				 semanage_user_extra_dbase_local(sh),
				 semanage_user_dbase_local(sh)) < 0)
		goto err;

	if (port_file_dbase_init(
		    sh,
		    semanage_path_read(SEMANAGE_ACTIVE, SEMANAGE_PORTS_LOCAL),
		    semanage_path(SEMANAGE_TMP, SEMANAGE_PORTS_LOCAL),
		    semanage_port_dbase_local(sh)) < 0)
		goto err;

	if (iface_file_dbase_init(sh,
				  semanage_path_read(SEMANAGE_ACTIVE,
						     SEMANAGE_INTERFACES_LOCAL),
				  semanage_path(SEMANAGE_TMP,
						SEMANAGE_INTERFACES_LOCAL),
				  semanage_iface_dbase_local(sh)) < 0)
		goto err;

	if (bool_file_dbase_init(sh,
				 semanage_path_read(SEMANAGE_ACTIVE,
						    SEMANAGE_BOOLEANS_LOCAL),
				 semanage_path(SEMANAGE_TMP,
					       SEMANAGE_BOOLEANS_LOCAL),
				 semanage_bool_dbase_local(sh)) < 0)
		goto err;

	if (fcontext_file_dbase_init(
		    sh,
		    semanage_path_read(SEMANAGE_ACTIVE,
				       SEMANAGE_STORE_FC_LOCAL),
		    semanage_path(SEMANAGE_TMP, SEMANAGE_STORE_FC_LOCAL),
		    semanage_fcontext_dbase_local(sh)) < 0)
		goto err;

	if (fcontext_file_dbase_init(
		    sh,
		    semanage_path_read(SEMANAGE_ACTIVE,
				       SEMANAGE_STORE_FC_HOMEDIRS),
		    semanage_path(SEMANAGE_TMP, SEMANAGE_STORE_FC_HOMEDIRS),
		    semanage_fcontext_dbase_homedirs(sh)) < 0)
		goto err;

	if (seuser_file_dbase_init(
		    sh,
		    semanage_path_read(SEMANAGE_ACTIVE, SEMANAGE_SEUSERS_LOCAL),
		    semanage_path(SEMANAGE_TMP, SEMANAGE_SEUSERS_LOCAL),
		    semanage_seuser_dbase_local(sh)) < 0)
		goto err;

	if (node_file_dbase_init(
		    sh,
		    semanage_path_read(SEMANAGE_ACTIVE, SEMANAGE_NODES_LOCAL),
		    semanage_path(SEMANAGE_TMP, SEMANAGE_NODES_LOCAL),
		    semanage_node_dbase_local(sh)) < 0)
		goto err;

	if (ibpkey_file_dbase_init(
		    sh,
		    semanage_path_read(SEMANAGE_ACTIVE, SEMANAGE_IBPKEYS_LOCAL),
		    semanage_path(SEMANAGE_TMP, SEMANAGE_IBPKEYS_LOCAL),
		    semanage_ibpkey_dbase_local(sh)) < 0)
		goto err;

	if (ibendport_file_dbase_init(
		    sh,
		    semanage_path_read(SEMANAGE_ACTIVE,
				       SEMANAGE_IBENDPORTS_LOCAL),
		    semanage_path(SEMANAGE_TMP, SEMANAGE_IBENDPORTS_LOCAL),
		    semanage_ibendport_dbase_local(sh)) < 0)
		goto err;

	/* Object databases: local modifications + policy */
	if (user_base_policydb_dbase_init(sh, SEMANAGE_STORE_KERNEL,
					  semanage_user_base_dbase_policy(sh)) <
	    0)
		goto err;

	if (user_base_policydb_dbase_init(sh, SEMANAGE_LINKED,
					  semanage_user_base_dbase_linked(sh)) <
	    0)
		goto err;

	if (user_extra_file_dbase_init(
		    sh,
		    semanage_path_read(SEMANAGE_ACTIVE, SEMANAGE_USERS_EXTRA),
		    semanage_path(SEMANAGE_TMP, SEMANAGE_USERS_EXTRA),
		    semanage_user_extra_dbase_policy(sh)) < 0)
		goto err;

	if (user_join_dbase_init(sh, semanage_user_base_dbase_policy(sh),
				 semanage_user_extra_dbase_policy(sh),
				 semanage_user_dbase_policy(sh)) < 0)
		goto err;

	if (port_policydb_dbase_init(sh, semanage_port_dbase_policy(sh)) < 0)
		goto err;

	if (ibpkey_policydb_dbase_init(sh, semanage_ibpkey_dbase_policy(sh)) <
	    0)
		goto err;

	if (ibendport_policydb_dbase_init(
		    sh, semanage_ibendport_dbase_policy(sh)) < 0)
		goto err;

	if (iface_policydb_dbase_init(sh, semanage_iface_dbase_policy(sh)) < 0)
		goto err;

	if (bool_policydb_dbase_init(sh, semanage_bool_dbase_policy(sh)) < 0)
		goto err;

	if (fcontext_file_dbase_init(
		    sh, semanage_path_read(SEMANAGE_ACTIVE, SEMANAGE_STORE_FC),
		    semanage_path(SEMANAGE_TMP, SEMANAGE_STORE_FC),
		    semanage_fcontext_dbase_policy(sh)) < 0)
		goto err;

	if (seuser_file_dbase_init(
		    sh,
		    semanage_path_read(SEMANAGE_ACTIVE, SEMANAGE_STORE_SEUSERS),
		    semanage_path(SEMANAGE_TMP, SEMANAGE_STORE_SEUSERS),
		    semanage_seuser_dbase_policy(sh)) < 0)
		goto err;

	if (node_policydb_dbase_init(sh, semanage_node_dbase_policy(sh)) < 0)
		goto err;

	/* Active kernel policy */
	if (bool_activedb_dbase_init(sh, semanage_bool_dbase_active(sh)) < 0)
		goto err;

	/* set the disable dontaudit value */
	path = semanage_path_read(SEMANAGE_ACTIVE, SEMANAGE_DISABLE_DONTAUDIT);

	if (stat(path, &sb) == 0)
		sepol_set_disable_dontaudit(sh->sepolh, 1);
	else if (errno == ENOENT) {
		/* The file does not exist */
		sepol_set_disable_dontaudit(sh->sepolh, 0);
	} else {
		ERR(sh, "Unable to access %s.", path);
		goto err;
	}

	return STATUS_SUCCESS;

err:
	ERR(sh, "could not establish direct connection");
	(void)semanage_direct_disconnect(sh);
	return STATUS_ERR;
}

static void semanage_direct_destroy(semanage_handle_t *sh
				    __attribute__((unused)))
{
	/* do nothing */
}

static int semanage_remove_tmps(semanage_handle_t *sh)
{
	if (sh->commit_err)
		return 0;

	/* destroy sandbox if it exists */
	if (semanage_remove_directory(
		    semanage_path(SEMANAGE_TMP, SEMANAGE_TOPLEVEL)) < 0) {
		if (errno != ENOENT) {
			ERR(sh, "Could not cleanly remove sandbox %s.",
			    semanage_path(SEMANAGE_TMP, SEMANAGE_TOPLEVEL));
			return -1;
		}
	}

	/* destroy tmp policy if it exists */
	if (semanage_remove_directory(semanage_final_path(
		    SEMANAGE_FINAL_TMP, SEMANAGE_FINAL_TOPLEVEL)) < 0) {
		if (errno != ENOENT) {
			ERR(sh, "Could not cleanly remove tmp %s.",
			    semanage_final_path(SEMANAGE_FINAL_TMP,
						SEMANAGE_FINAL_TOPLEVEL));
			return -1;
		}
	}

	return 0;
}

static int semanage_direct_disconnect(semanage_handle_t *sh)
{
	int retval = 0;

	/* destroy transaction and remove tmp files if no commit error */
	if (sh->is_in_transaction) {
		retval = semanage_remove_tmps(sh);
		semanage_release_trans_lock(sh);
	}

	/* Release object databases: local modifications */
	user_base_file_dbase_release(semanage_user_base_dbase_local(sh));
	user_extra_file_dbase_release(semanage_user_extra_dbase_local(sh));
	user_join_dbase_release(semanage_user_dbase_local(sh));
	port_file_dbase_release(semanage_port_dbase_local(sh));
	ibpkey_file_dbase_release(semanage_ibpkey_dbase_local(sh));
	ibendport_file_dbase_release(semanage_ibendport_dbase_local(sh));
	iface_file_dbase_release(semanage_iface_dbase_local(sh));
	bool_file_dbase_release(semanage_bool_dbase_local(sh));
	fcontext_file_dbase_release(semanage_fcontext_dbase_local(sh));
	fcontext_file_dbase_release(semanage_fcontext_dbase_homedirs(sh));
	seuser_file_dbase_release(semanage_seuser_dbase_local(sh));
	node_file_dbase_release(semanage_node_dbase_local(sh));

	/* Release object databases: local modifications + policy */
	user_base_policydb_dbase_release(semanage_user_base_dbase_policy(sh));
	user_base_policydb_dbase_release(semanage_user_base_dbase_linked(sh));
	user_extra_file_dbase_release(semanage_user_extra_dbase_policy(sh));
	user_join_dbase_release(semanage_user_dbase_policy(sh));
	port_policydb_dbase_release(semanage_port_dbase_policy(sh));
	ibpkey_policydb_dbase_release(semanage_ibpkey_dbase_policy(sh));
	ibendport_policydb_dbase_release(semanage_ibendport_dbase_policy(sh));
	iface_policydb_dbase_release(semanage_iface_dbase_policy(sh));
	bool_policydb_dbase_release(semanage_bool_dbase_policy(sh));
	fcontext_file_dbase_release(semanage_fcontext_dbase_policy(sh));
	seuser_file_dbase_release(semanage_seuser_dbase_policy(sh));
	node_policydb_dbase_release(semanage_node_dbase_policy(sh));

	/* Release object databases: active kernel policy */
	bool_activedb_dbase_release(semanage_bool_dbase_active(sh));

	return retval;
}

static int semanage_direct_begintrans(semanage_handle_t *sh)
{
	/*
	 * A caller that never calls semanage_set_create_store()
	 * may be running against a fresh writable store that has
	 * no active/ tree yet. Any transaction needs a writable
	 * skeleton - <root>/<type>/, active/, active/modules/ and
	 * the read lock - so create it here rather than failing at
	 * the trans-lock open or the sandbox copy.
	 * semanage_create_store() is idempotent.
	 */
	if (semanage_create_store(sh, 1) < 0) {
		return -1;
	}

	if (semanage_get_trans_lock(sh) < 0) {
		return -1;
	}
	/* A commit that failed may not have been able to put back the store
	 * and all the files that were installed before it.  Do that now,
	 * with the lock and before anything of this transaction reads the
	 * store or an installed file, or do not begin. */
	if (semanage_recover_final(sh) < 0) {
		goto err_unlock;
	}
	if ((semanage_make_sandbox(sh)) < 0) {
		goto err_unlock;
	}
	if ((semanage_make_final(sh)) < 0) {
		goto err_unlock;
	}
	return 0;

err_unlock:
	semanage_release_trans_lock(sh);
	return -1;
}

/********************* utility functions *********************/

/* Takes a module stored in 'module_data' and parses its headers.
 * Sets reference variables 'module_name' to module's name, and
 * 'version' to module's version.  The caller is responsible for
 * free()ing 'module_name', and 'version'; they will be
 * set to NULL upon entering this function.  Returns 0 on success, -1
 * if out of memory.
 */
static int parse_module_headers(semanage_handle_t *sh, char *module_data,
				size_t data_len, char **module_name,
				char **version)
{
	struct sepol_policy_file *pf;
	int file_type;
	*module_name = *version = NULL;

	if (sepol_policy_file_create(&pf)) {
		ERR(sh, "Out of memory!");
		return -1;
	}
	sepol_policy_file_set_mem(pf, module_data, data_len);
	sepol_policy_file_set_handle(pf, sh->sepolh);
	if (module_data != NULL && data_len > 0)
		sepol_module_package_info(pf, &file_type, module_name, version);
	sepol_policy_file_free(pf);

	return 0;
}

/* Writes a block of data to a file.  Returns 0 on success, -1 on
 * error. */
static int write_file(semanage_handle_t *sh, const char *filename,
		      const char *data, size_t num_bytes)
{
	int out;

	if ((out = open(filename, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
			S_IRUSR | S_IWUSR)) == -1) {
		ERR(sh, "Could not open %s for writing.", filename);
		return -1;
	}
	if (write_full(out, data, num_bytes) == -1) {
		ERR(sh, "Error while writing to %s.", filename);
		close(out);
		return -1;
	}
	if (close(out) == -1 && errno != EINTR) {
		ERR(sh, "Error while closing %s.", filename);
		return -1;
	}
	return 0;
}

/* Take @content as the file_contexts.subs of the store from the commit of
 * this transaction on.  It is one more file of the final tmp, which is made
 * anew for every transaction: the commit installs it with the others, and
 * puts the installed one back with them if it fails.  The commit installs
 * what is under the name of the file, so @content is written under another
 * name and only gets that name when all of it is there: a call that fails
 * leaves what an earlier one has set, or no file.  Returns 0 on success,
 * -1 on error.
 */
int semanage_direct_set_fc_subs(semanage_handle_t *sh, const char *content)
{
	const char *path =
		semanage_final_path(SEMANAGE_FINAL_TMP, SEMANAGE_FC_SUBS);
	char tmp[PATH_MAX];
	int n, errsv;

	if (!path)
		return -1;
	n = snprintf(tmp, sizeof(tmp), "%s~new", path);
	if (n < 0 || n >= (int)sizeof(tmp)) {
		errno = ENAMETOOLONG;
		ERR(sh, "Unable to compose the final paths.");
		return -1;
	}

	if (write_file(sh, tmp, content, strlen(content)) < 0)
		goto err;
	if (rename(tmp, path) < 0) {
		ERR(sh, "Could not rename %s to %s.", tmp, path);
		goto err;
	}
	return 0;

err:
	errsv = errno;
	(void)unlink(tmp);
	errno = errsv;
	return -1;
}

/*
 * Empty the baseline that a commit without re-linking starts from, when the
 * modules have no entries for it. An old one would bring back its entries.
 */
static int clear_linked_file(semanage_handle_t *sh,
			     enum semanage_sandbox_defs file)
{
	const char *path = semanage_path(SEMANAGE_TMP, file);

	return path ? write_file(sh, path, "", 0) : -1;
}

static int semanage_direct_update_user_extra(semanage_handle_t *sh,
					     cil_db_t *cildb)
{
	const char *ofilename = NULL;
	int retval = -1;
	char *data = NULL;
	size_t size = 0;

	dbase_config_t *pusers_extra = semanage_user_extra_dbase_policy(sh);

	retval = cil_userprefixes_to_string(cildb, &data, &size);
	if (retval != SEPOL_OK) {
		goto cleanup;
	}

	if (size > 0) {
		/*
		 * Write the users_extra entries from CIL modules.
		 * This file is used as our baseline when we do not require
		 * re-linking.
		 */
		ofilename = semanage_path(SEMANAGE_TMP,
					  SEMANAGE_USERS_EXTRA_LINKED);
		if (ofilename == NULL) {
			retval = -1;
			goto cleanup;
		}
		retval = write_file(sh, ofilename, data, size);
		if (retval < 0)
			goto cleanup;

		/*
		 * Write the users_extra file; users_extra.local
		 * will be merged into this file.
		 */
		ofilename = semanage_path(SEMANAGE_TMP, SEMANAGE_USERS_EXTRA);
		if (ofilename == NULL) {
			retval = -1;
			goto cleanup;
		}
		retval = write_file(sh, ofilename, data, size);
		if (retval < 0)
			goto cleanup;

		pusers_extra->dtable->drop_cache(pusers_extra->dbase);

	} else {
		retval = clear_linked_file(sh, SEMANAGE_USERS_EXTRA_LINKED);
		if (retval < 0)
			goto cleanup;

		retval = pusers_extra->dtable->clear(sh, pusers_extra->dbase);
	}

cleanup:
	free(data);

	return retval;
}

static int semanage_direct_update_seuser(semanage_handle_t *sh, cil_db_t *cildb)
{
	const char *ofilename = NULL;
	int retval = -1;
	char *data = NULL;
	size_t size = 0;

	dbase_config_t *pseusers = semanage_seuser_dbase_policy(sh);

	retval = cil_selinuxusers_to_string(cildb, &data, &size);
	if (retval != SEPOL_OK) {
		goto cleanup;
	}

	if (size > 0) {
		/*
		 * Write the seusers entries from CIL modules.
		 * This file is used as our baseline when we do not require
		 * re-linking.
		 */
		ofilename =
			semanage_path(SEMANAGE_TMP, SEMANAGE_SEUSERS_LINKED);
		if (ofilename == NULL) {
			retval = -1;
			goto cleanup;
		}
		retval = write_file(sh, ofilename, data, size);
		if (retval < 0)
			goto cleanup;

		/*
		 * Write the seusers file; seusers.local will be merged into
		 * this file.
		 */
		ofilename = semanage_path(SEMANAGE_TMP, SEMANAGE_STORE_SEUSERS);
		if (ofilename == NULL) {
			retval = -1;
			goto cleanup;
		}
		retval = write_file(sh, ofilename, data, size);
		if (retval < 0)
			goto cleanup;

		pseusers->dtable->drop_cache(pseusers->dbase);
	} else {
		retval = clear_linked_file(sh, SEMANAGE_SEUSERS_LINKED);
		if (retval < 0)
			goto cleanup;

		retval = pseusers->dtable->clear(sh, pseusers->dbase);
	}

cleanup:
	free(data);

	return retval;
}

static int append_read(semanage_handle_t *sh, int fd, char **buf, size_t *len,
		       size_t *cap)
{
	ssize_t r;

	if (*len == *cap) {
		ssize_t ncap;
		char *tmp;

		if (__builtin_mul_overflow(*cap ? *cap : 4096, 2, &ncap)) {
			ERR(sh, "Overflow");
			return -1;
		}
		tmp = realloc(*buf, ncap);
		if (!tmp) {
			ERR(sh, "Out of memory.");
			return -1;
		}
		*buf = tmp;
		*cap = ncap;
	}

	r = read(fd, *buf + *len, *cap - *len);
	if (r < 0) {
		if (errno == EINTR || errno == EAGAIN)
			return 1;
		ERR(sh, "Failed to read from pipe.");
		return -1;
	}
	if (r == 0)
		return 0;
	*len += (size_t)r;
	return 1;
}

static int pump_pipes(semanage_handle_t *sh, int in_fd, int out_fd, int err_fd,
		      const char *in_data, size_t in_len, char **out_data,
		      size_t *out_len, char **err_data, size_t *err_len)
{
	size_t in_off = 0, out_cap = 0, err_cap = 0;
	int rc = 0;

	*out_data = NULL;
	*out_len = 0;
	*err_data = NULL;
	*err_len = 0;

	while (in_fd >= 0 || out_fd >= 0 || err_fd >= 0) {
		struct pollfd pfd[3];

		int n = 0, i_in = -1, i_out = -1, i_err = -1;

		if (in_fd >= 0) {
			pfd[n].fd = in_fd;
			pfd[n].events = POLLOUT;
			i_in = n++;
		}
		if (out_fd >= 0) {
			pfd[n].fd = out_fd;
			pfd[n].events = POLLIN;
			i_out = n++;
		}
		if (err_fd >= 0) {
			pfd[n].fd = err_fd;
			pfd[n].events = POLLIN;
			i_err = n++;
		}

		if (poll(pfd, n, -1) < 0) {
			if (errno == EINTR)
				continue;
			ERR(sh, "poll() failed.");
			rc = -1;
			break;
		}

		if (i_in >= 0 && (pfd[i_in].revents & (POLLOUT | POLLERR))) {
			ssize_t w =
				write(in_fd, in_data + in_off, in_len - in_off);
			if (w < 0) {
				if (errno != EINTR && errno != EAGAIN) {
					ERR(sh,
					    "Failed to write to input pipe.");
					rc = -1;
					close(in_fd);
					in_fd = -1;
				}
			} else {
				in_off += (size_t)w;
				if (in_off == in_len) {
					close(in_fd);
					in_fd = -1;
				}
			}
		}

		if (i_out >= 0 &&
		    (pfd[i_out].revents & (POLLIN | POLLHUP | POLLERR))) {
			int r = append_read(sh, out_fd, out_data, out_len,
					    &out_cap);
			if (r <= 0) {
				if (r < 0)
					rc = -1;
				close(out_fd);
				out_fd = -1;
			}
		}

		if (i_err >= 0 &&
		    (pfd[i_err].revents & (POLLIN | POLLHUP | POLLERR))) {
			int r = append_read(sh, err_fd, err_data, err_len,
					    &err_cap);
			if (r <= 0) {
				if (r < 0)
					rc = -1;
				close(err_fd);
				err_fd = -1;
			}
		}
	}

	if (in_fd >= 0)
		close(in_fd);
	if (out_fd >= 0)
		close(out_fd);
	if (err_fd >= 0)
		close(err_fd);

	return rc;
}

// Forward error messages to redirected stderr pipe
#define ERR_CHILD_STDERR(handle, ...)                                          \
	{                                                                      \
		char buf[2048];                                                \
		int errsv = errno, n;                                          \
		(void)!write_full(err_fd[PIPE_WRITE],                          \
				  "libsemanage.semanage_pipe_data: ",          \
				  strlen("libsemanage.semanage_pipe_data: ")); \
		n = snprintf(buf, sizeof(buf), __VA_ARGS__);                   \
		if (n > 0) {                                                   \
			if ((size_t)n >= sizeof(buf))                          \
				n = sizeof(buf) - 1;                           \
			(void)!write_full(err_fd[PIPE_WRITE], buf, (size_t)n); \
		}                                                              \
		if (errsv) {                                                   \
			errno = errsv;                                         \
			n = snprintf(buf, sizeof(buf), " (%m).");              \
			if (n > 0) {                                           \
				if ((size_t)n >= sizeof(buf))                  \
					n = sizeof(buf) - 1;                   \
				(void)!write_full(err_fd[PIPE_WRITE], buf, n); \
			}                                                      \
		}                                                              \
		(void)!write_full(err_fd[PIPE_WRITE], "\n", strlen("\n"));     \
		(void)!fsync(err_fd[PIPE_WRITE]);                              \
	}

static int semanage_pipe_data(semanage_handle_t *sh, const char *path,
			      const char *in_data, size_t in_data_len,
			      char **out_data, size_t *out_data_len,
			      char **err_data, size_t *err_data_len)
{
	int input_fd[2] = { -1, -1 };
	int output_fd[2] = { -1, -1 };
	int err_fd[2] = { -1, -1 };
	pid_t pid;
	char *data_read = NULL;
	char *err_data_read = NULL;
	int retval;
	int status = 0;
	size_t data_read_len = 0;
	size_t err_data_read_len = 0;
	struct sigaction old_signal;
	struct sigaction new_signal;
	new_signal.sa_handler = SIG_IGN;
	sigemptyset(&new_signal.sa_mask);
	new_signal.sa_flags = 0;
	/* This is needed in case the read end of input_fd is closed causing a SIGPIPE signal to be sent.
	 * If SIGPIPE is not caught, the signal will cause semanage to terminate immediately. The sigaction below
	 * creates a new_signal that ignores SIGPIPE allowing the write to exit cleanly.
	 *
	 * Another sigaction is called in cleanup to restore the original behavior when a SIGPIPE is received.
	 */
	sigaction(SIGPIPE, &new_signal, &old_signal);

	retval = pipe2(input_fd, O_CLOEXEC);
	if (retval == -1) {
		ERR(sh, "Unable to create pipe for input pipe.");
		goto cleanup;
	}
	/* Our write end only; the compiler keeps a blocking stdin. A write()
	 * that sleeps stops pump_pipes() from draining stdout and stderr. */
	retval = fcntl(input_fd[PIPE_WRITE], F_SETFL, O_NONBLOCK);
	if (retval == -1) {
		ERR(sh, "Unable to make input pipe non-blocking.");
		goto cleanup;
	}
	retval = pipe2(output_fd, O_CLOEXEC);
	if (retval == -1) {
		ERR(sh, "Unable to create pipe for output pipe.");
		goto cleanup;
	}
	retval = pipe2(err_fd, O_CLOEXEC);
	if (retval == -1) {
		ERR(sh, "Unable to create pipe for error pipe.");
		goto cleanup;
	}

	pid = fork();
	if (pid == -1) {
		ERR(sh, "Unable to fork from parent.");
		retval = -1;
		goto cleanup;
	} else if (pid == 0) {
		retval = dup2(input_fd[PIPE_READ], STDIN_FILENO);
		if (retval == -1) {
			ERR(sh, "Unable to dup2 input pipe.");
			goto child_err;
		}
		retval = dup2(output_fd[PIPE_WRITE], STDOUT_FILENO);
		if (retval == -1) {
			ERR(sh, "Unable to dup2 output pipe.");
			goto child_err;
		}
		retval = dup2(err_fd[PIPE_WRITE], STDERR_FILENO);
		if (retval == -1) {
			ERR(sh, "Unable to dup2 error pipe.");
			goto child_err;
		}

		retval = close(input_fd[PIPE_WRITE]);
		if (retval == -1) {
			ERR_CHILD_STDERR(sh, "Unable to close input pipe.");
			goto child_err;
		}
		retval = close(output_fd[PIPE_READ]);
		if (retval == -1) {
			ERR_CHILD_STDERR(sh, "Unable to close output pipe.");
			goto child_err;
		}
		retval = close(err_fd[PIPE_READ]);
		if (retval == -1) {
			ERR_CHILD_STDERR(sh, "Unable to close error pipe.");
			goto child_err;
		}
		execl(path, path, NULL);
		ERR_CHILD_STDERR(sh, "Unable to execute %s.", path);

child_err:
		_exit(EXIT_FAILURE);
	} else {
		int any_err = 0;

		retval = close(input_fd[PIPE_READ]);
		input_fd[PIPE_READ] = -1;
		if (retval == -1) {
			ERR(sh, "Unable to close read end of input pipe.");
			any_err = 1;
		}

		retval = close(output_fd[PIPE_WRITE]);
		output_fd[PIPE_WRITE] = -1;
		if (retval == -1) {
			ERR(sh, "Unable to close write end of output pipe.");
			any_err = 1;
		}

		retval = close(err_fd[PIPE_WRITE]);
		err_fd[PIPE_WRITE] = -1;
		if (retval == -1) {
			ERR(sh, "Unable to close write end of error pipe.");
			any_err = 1;
		}

		retval = pump_pipes(sh, input_fd[PIPE_WRITE],
				    output_fd[PIPE_READ], err_fd[PIPE_READ],
				    in_data, in_data_len, &data_read,
				    &data_read_len, &err_data_read,
				    &err_data_read_len);
		input_fd[PIPE_WRITE] = -1;
		output_fd[PIPE_READ] = -1;
		err_fd[PIPE_READ] = -1;
		if (retval != 0)
			any_err = 1;

		errno = ENODATA;
		if (waitpid(pid, &status, 0) == -1 || !WIFEXITED(status)) {
			ERR(sh, "Child process %s did not exit cleanly.", path);
			retval = -1;
			goto cleanup;
		}
		if (WEXITSTATUS(status) != 0) {
			ERR(sh, "Child process %s failed with code: %d.", path,
			    WEXITSTATUS(status));
			retval = -1;
			goto cleanup;
		}

		if (any_err) {
			retval = -1;
			goto cleanup;
		}
	}

	retval = 0;

cleanup:
	sigaction(SIGPIPE, &old_signal, NULL);

	if (data_read != NULL) {
		*out_data = data_read;
		*out_data_len = data_read_len;
	}

	if (err_data_read != NULL) {
		*err_data = err_data_read;
		*err_data_len = err_data_read_len;
	}

	if (output_fd[PIPE_READ] != -1) {
		close(output_fd[PIPE_READ]);
	}
	if (output_fd[PIPE_WRITE] != -1) {
		close(output_fd[PIPE_WRITE]);
	}
	if (err_fd[PIPE_READ] != -1) {
		close(err_fd[PIPE_READ]);
	}
	if (err_fd[PIPE_WRITE] != -1) {
		close(err_fd[PIPE_WRITE]);
	}
	if (input_fd[PIPE_READ] != -1) {
		close(input_fd[PIPE_READ]);
	}
	if (input_fd[PIPE_WRITE] != -1) {
		close(input_fd[PIPE_WRITE]);
	}

	return retval;
}

static int semanage_direct_write_langext(semanage_handle_t *sh,
					 const char *lang_ext,
					 const semanage_module_info_t *modinfo)
{
	int ret = -1;
	FILE *fp = NULL;
	char fn[PATH_MAX];

	ret = semanage_module_get_path(
		sh, modinfo, SEMANAGE_MODULE_PATH_LANG_EXT, fn, sizeof(fn));
	if (ret != 0) {
		goto cleanup;
	}

	fp = fopen(fn, "we");
	if (fp == NULL) {
		ERR(sh, "Unable to open %s module ext file.", modinfo->name);
		ret = -1;
		goto cleanup;
	}

	if (fputs(lang_ext, fp) < 0) {
		ERR(sh, "Unable to write %s module ext file.", modinfo->name);
		ret = -1;
		goto cleanup;
	}

	if (fclose(fp) != 0 && errno != EINTR) {
		ERR(sh, "Unable to close %s module ext file.", modinfo->name);
		fp = NULL;
		ret = -1;
		goto cleanup;
	}

	fp = NULL;

	ret = 0;

cleanup:
	if (fp != NULL)
		fclose(fp);

	return ret;
}

static void update_checksum_with_len(Sha256Context *context, size_t s)
{
	int i;
	uint8_t buffer[8];

	for (i = 0; i < 8; i++) {
		buffer[i] = s & 0xff;
		s >>= 8;
	}
	Sha256Update(context, buffer, 8);
}

static void update_checksum_with_bool(Sha256Context *context, bool b)
{
	uint8_t byte;

	byte = b ? UINT8_C(1) : UINT8_C(0);
	Sha256Update(context, &byte, 1);
}

static int semanage_compile_module(semanage_handle_t *sh,
				   semanage_module_info_t *modinfo,
				   Sha256Context *context)
{
	char cil_path[PATH_MAX];
	char hll_path[PATH_MAX];
	char module_path[PATH_MAX];
	char *compiler_path = NULL;
	char *cil_data = NULL;
	char *err_data = NULL;
	char *start = NULL;
	char *end = NULL;
	int status = 0;
	size_t cil_data_len = 0;
	size_t err_data_len = 0;
	struct file_contents hll_contents = {};

	if (!strcasecmp(modinfo->lang_ext, "cil")) {
		goto cleanup;
	}

	status = semanage_get_hll_compiler_path(sh, modinfo->lang_ext,
						&compiler_path);
	if (status != 0) {
		goto cleanup;
	}

	status = semanage_module_get_path(sh, modinfo, SEMANAGE_MODULE_PATH_CIL,
					  cil_path, sizeof(cil_path));
	if (status != 0) {
		goto cleanup;
	}

	status = semanage_module_find_path(sh, modinfo,
					   SEMANAGE_MODULE_PATH_HLL, hll_path,
					   sizeof(hll_path));
	if (status != 0) {
		goto cleanup;
	}

	status = map_compressed_file(sh, hll_path, &hll_contents);
	if (status < 0) {
		ERR(sh, "Unable to read file %s.", hll_path);
		goto cleanup;
	}

	status = semanage_pipe_data(sh, compiler_path, hll_contents.data,
				    hll_contents.len, &cil_data, &cil_data_len,
				    &err_data, &err_data_len);
	if (err_data_len > 0) {
		int errsv = errno;

		errno = 0;

		for (start = end = err_data; end < err_data + err_data_len;
		     end++) {
			if (*end == '\n') {
				ERR(sh, "%s: %.*s.", modinfo->name,
				    (int)(end - start), start);
				start = end + 1;
			}
		}

		if (end != start) {
			ERR(sh, "%s: %.*s.", modinfo->name, (int)(end - start),
			    start);
		}

		errno = errsv;
	}
	if (status != 0) {
		goto cleanup;
	}

	if (context) {
		update_checksum_with_len(context, cil_data_len);
		Sha256Update(context, cil_data, cil_data_len);
	}

	/* Vendor-only modules have no writable directory for their CIL cache. */
	status = semanage_module_get_path(sh, modinfo,
					  SEMANAGE_MODULE_PATH_NAME,
					  module_path, sizeof(module_path));
	if (status != 0)
		goto cleanup;
	status = semanage_mkpath(sh, module_path);
	if (status != 0)
		goto cleanup;

	status = write_compressed_file(sh, cil_path, cil_data, cil_data_len);
	if (status == -1) {
		ERR(sh, "Failed to write %s.", cil_path);
		goto cleanup;
	}

	if (sh->conf->remove_hll) {
		const char *rw = semanage_path(SEMANAGE_TMP, SEMANAGE_MODULES);

		/*
		 * Only remove a HLL that lives in the writable sandbox;
		 * a ro-store-root vendor module keeps its HLL.
		 */
		if (strncmp(hll_path, rw, strlen(rw)) == 0) {
			status = unlink(hll_path);
			if (status != 0) {
				ERR(sh, "Error while removing HLL file %s.",
				    hll_path);
				goto cleanup;
			}

			status = semanage_direct_write_langext(sh, "cil",
							       modinfo);
			if (status != 0) {
				goto cleanup;
			}
		}
	}

cleanup:
	unmap_compressed_file(&hll_contents);
	free(cil_data);
	free(err_data);
	free(compiler_path);

	return status;
}

static int modinfo_cmp(const void *a, const void *b)
{
	const semanage_module_info_t *ma = a;
	const semanage_module_info_t *mb = b;

	return strcmp(ma->name, mb->name);
}

struct extra_checksum_params {
	int disable_dontaudit;
	int preserve_tunables;
	int target_platform;
	int policyvers;
	int handle_unknown;
	int expand_check;
	int multiple_decls;
	int optimize_policy;
};

static int semanage_module_external_hll(semanage_handle_t *sh,
					const semanage_module_info_t *modinfo)
{
	char source[PATH_MAX], writable[PATH_MAX];

	if (!strcasecmp(modinfo->lang_ext, "cil") || !semanage_ro_root_count())
		return 0;

	if (semanage_module_find_path(sh, modinfo, SEMANAGE_MODULE_PATH_HLL,
				      source, sizeof(source)) != 0 ||
	    semanage_module_get_path(sh, modinfo, SEMANAGE_MODULE_PATH_HLL,
				     writable, sizeof(writable)) != 0)
		return -1;

	return strcmp(source, writable) != 0;
}

static int
semanage_compile_hll_modules(semanage_handle_t *sh,
			     semanage_module_info_t *modinfos, int num_modinfos,
			     const struct extra_checksum_params *extra,
			     char *cil_checksum)
{
	/* to be incremented when checksum input data format changes */
	static const size_t CHECKSUM_EPOCH = 3;

	int i, status;
	char cil_path[PATH_MAX];
	struct stat sb;
	Sha256Context context;
	SHA256_HASH hash;
	struct file_contents contents = {};

	assert(sh);
	assert(modinfos);

	/* Sort modules by name to get consistent ordering. */
	qsort(modinfos, num_modinfos, sizeof(*modinfos), &modinfo_cmp);

	Sha256Initialise(&context);
	update_checksum_with_len(&context, CHECKSUM_EPOCH);
	update_checksum_with_bool(&context, !!extra->disable_dontaudit);
	update_checksum_with_bool(&context, !!extra->preserve_tunables);
	update_checksum_with_len(&context, (size_t)extra->target_platform);
	update_checksum_with_len(&context, (size_t)extra->policyvers);
	update_checksum_with_len(&context, (size_t)extra->handle_unknown);
	update_checksum_with_bool(&context, !!extra->expand_check);
	update_checksum_with_bool(&context, !!extra->multiple_decls);
	update_checksum_with_bool(&context, !!extra->optimize_policy);

	/* prefix with module count to avoid collisions */
	update_checksum_with_len(&context, num_modinfos);
	for (i = 0; i < num_modinfos; i++) {
		int external_hll =
			semanage_module_external_hll(sh, &modinfos[i]);

		if (external_hll < 0)
			return -1;

		status = semanage_module_find_path(sh, &modinfos[i],
						   SEMANAGE_MODULE_PATH_CIL,
						   cil_path, sizeof(cil_path));
		if (status != 0)
			return -1;

		/*
		 * RO sources can change independently of the writable CIL
		 * cache. A CIL module has no cache to ignore: its CIL file
		 * is the source and semanage_compile_module() does not
		 * checksum it.
		 */
		if (!strcasecmp(modinfos[i].lang_ext, "cil") ||
		    (!external_hll && !semanage_get_ignore_module_cache(sh))) {
			status = stat(cil_path, &sb);
			if (status == 0) {
				status = map_compressed_file(sh, cil_path,
							     &contents);
				if (status < 0) {
					ERR(sh, "Error mapping file: %s",
					    cil_path);
					return -1;
				}

				/* prefix with length to avoid collisions */
				update_checksum_with_len(&context,
							 contents.len);
				Sha256Update(&context, contents.data,
					     contents.len);

				unmap_compressed_file(&contents);
				continue;
			} else if (errno != ENOENT) {
				ERR(sh, "Unable to access %s.", cil_path);
				return -1; //an error in the "stat" call
			}
		}

		status = semanage_compile_module(sh, &modinfos[i], &context);
		if (status < 0)
			return -1;
	}
	Sha256Finalise(&context, &hash);

	semanage_hash_to_checksum_string(hash.bytes, cil_checksum);
	return 0;
}

static int semanage_compare_checksum(semanage_handle_t *sh,
				     const char *reference)
{
	const char *path =
		semanage_path(SEMANAGE_TMP, SEMANAGE_MODULES_CHECKSUM);
	struct stat sb;
	int fd, retval;
	char *data;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd == -1) {
		if (errno != ENOENT) {
			ERR(sh, "Unable to open %s.", path);
			return -1;
		}
		/* Checksum file not present - force a rebuild. */
		return 1;
	}

	if (fstat(fd, &sb) == -1) {
		ERR(sh, "Unable to stat %s.", path);
		retval = -1;
		goto out_close;
	}

	if (sb.st_size != (off_t)CHECKSUM_CONTENT_SIZE) {
		/* Incompatible/invalid hash type - just force a rebuild. */
		WARN(sh, "Module checksum invalid - forcing a rebuild.");
		retval = 1;
		goto out_close;
	}

	data = mmap(NULL, CHECKSUM_CONTENT_SIZE, PROT_READ, MAP_PRIVATE, fd, 0);
	if (data == MAP_FAILED) {
		ERR(sh, "Unable to mmap %s.", path);
		retval = -1;
		goto out_close;
	}

	retval = memcmp(data, reference, CHECKSUM_CONTENT_SIZE) != 0;
	munmap(data, sb.st_size);
out_close:
	close(fd);
	return retval;
}

static int semanage_write_modules_checksum(semanage_handle_t *sh,
					   const char *checksum)
{
	const char *path =
		semanage_path(SEMANAGE_TMP, SEMANAGE_MODULES_CHECKSUM);

	return write_file(sh, path, checksum, CHECKSUM_CONTENT_SIZE);
}

/* Files that must exist in order to skip policy rebuild. */
static const int semanage_computed_files[] = {
	SEMANAGE_STORE_KERNEL,	 SEMANAGE_STORE_FC,
	SEMANAGE_STORE_SEUSERS,	 SEMANAGE_LINKED,
	SEMANAGE_SEUSERS_LINKED, SEMANAGE_USERS_EXTRA_LINKED
};

/* Copies a file from src to dst. If dst already exists then
 * overwrite it. If source doesn't exist then return success.
 * Returns 0 on success, -1 on error. */
static int copy_file_if_exists(semanage_handle_t *sh, const char *src,
			       const char *dst, mode_t mode)
{
	int rc = semanage_copy_file(sh, src, dst, mode, false);
	return (rc < 0 && errno != ENOENT) ? rc : 0;
}

/********************* direct API functions ********************/

/* Commits all changes in sandbox to the actual kernel policy.
 * Returns commit number on success, -1 on error.
 */
static int semanage_direct_commit(semanage_handle_t *sh)
{
	char **mod_filenames = NULL;
	char *fc_buffer = NULL;
	size_t fc_buffer_len = 0;
	const char *ofilename = NULL;
	const char *path;
	int retval = -1, num_modinfos = 0, i;
	sepol_policydb_t *out = NULL;
	struct cil_db *cildb = NULL;
	semanage_module_info_t *modinfos = NULL;
	mode_t mask = umask(0077);
	struct stat sb;
	char modules_checksum[CHECKSUM_CONTENT_SIZE + 1 /* '\0' */];
	struct extra_checksum_params extra;

	int do_rebuild, do_write_kernel, do_install, do_reload;
	int fc_subs_modified;
	int fcontexts_modified, ports_modified, seusers_modified,
		users_modified, disable_dontaudit, preserve_tunables,
		ibpkeys_modified, ibendports_modified;
	dbase_config_t *users = semanage_user_dbase_local(sh);
	dbase_config_t *users_base = semanage_user_base_dbase_local(sh);
	dbase_config_t *pusers = semanage_user_dbase_policy(sh);
	dbase_config_t *pusers_base = semanage_user_base_dbase_policy(sh);
	dbase_config_t *pusers_extra = semanage_user_extra_dbase_policy(sh);
	dbase_config_t *ports = semanage_port_dbase_local(sh);
	dbase_config_t *pports = semanage_port_dbase_policy(sh);
	dbase_config_t *ibpkeys = semanage_ibpkey_dbase_local(sh);
	dbase_config_t *pibpkeys = semanage_ibpkey_dbase_policy(sh);
	dbase_config_t *ibendports = semanage_ibendport_dbase_local(sh);
	dbase_config_t *pibendports = semanage_ibendport_dbase_policy(sh);
	dbase_config_t *bools = semanage_bool_dbase_local(sh);
	dbase_config_t *pbools = semanage_bool_dbase_policy(sh);
	dbase_config_t *ifaces = semanage_iface_dbase_local(sh);
	dbase_config_t *pifaces = semanage_iface_dbase_policy(sh);
	dbase_config_t *nodes = semanage_node_dbase_local(sh);
	dbase_config_t *pnodes = semanage_node_dbase_policy(sh);
	dbase_config_t *fcontexts = semanage_fcontext_dbase_local(sh);
	dbase_config_t *pfcontexts = semanage_fcontext_dbase_policy(sh);
	dbase_config_t *seusers = semanage_seuser_dbase_local(sh);
	dbase_config_t *pseusers = semanage_seuser_dbase_policy(sh);

	/* Modified flags that we need to use more than once. */
	ports_modified = ports->dtable->is_modified(ports->dbase);
	ibpkeys_modified = ibpkeys->dtable->is_modified(ibpkeys->dbase);
	ibendports_modified =
		ibendports->dtable->is_modified(ibendports->dbase);
	seusers_modified = seusers->dtable->is_modified(seusers->dbase);
	users_modified = users->dtable->is_modified(users->dbase);
	fcontexts_modified = fcontexts->dtable->is_modified(fcontexts->dbase);

	/* Before we do anything else, flush the join to its component parts.
	 * This *does not* flush to disk automatically */
	if (users_modified) {
		retval = users->dtable->flush(sh, users->dbase);
		if (retval < 0)
			goto cleanup;
	}

	/* Rebuild if explicitly requested or any module changes occurred. */
	do_rebuild = sh->do_rebuild | sh->modules_modified;

	/* Create or remove the disable_dontaudit flag file. */
	path = semanage_path(SEMANAGE_TMP, SEMANAGE_DISABLE_DONTAUDIT);
	if (stat(path, &sb) == 0)
		do_rebuild |= !(sepol_get_disable_dontaudit(sh->sepolh) == 1);
	else if (errno == ENOENT) {
		/* The file does not exist */
		do_rebuild |= (sepol_get_disable_dontaudit(sh->sepolh) == 1);
	} else {
		ERR(sh, "Unable to access %s.", path);
		retval = -1;
		goto cleanup;
	}
	if (sepol_get_disable_dontaudit(sh->sepolh) == 1) {
		FILE *touch;
		touch = fopen(path, "we");
		if (touch != NULL) {
			if (fclose(touch) != 0 && errno != EINTR) {
				ERR(sh,
				    "Error attempting to create disable_dontaudit flag.");
				retval = -1;
				goto cleanup;
			}
		} else {
			ERR(sh,
			    "Error attempting to create disable_dontaudit flag.");
			retval = -1;
			goto cleanup;
		}
	} else {
		if (remove(path) == -1 && errno != ENOENT) {
			ERR(sh, "Error removing the disable_dontaudit flag.");
			retval = -1;
			goto cleanup;
		}
	}

	/* Create or remove the preserve_tunables flag file. */
	path = semanage_path(SEMANAGE_TMP, SEMANAGE_PRESERVE_TUNABLES);
	if (stat(path, &sb) == 0)
		do_rebuild |= !(sepol_get_preserve_tunables(sh->sepolh) == 1);
	else if (errno == ENOENT) {
		/* The file does not exist */
		do_rebuild |= (sepol_get_preserve_tunables(sh->sepolh) == 1);
	} else {
		ERR(sh, "Unable to access %s.", path);
		retval = -1;
		goto cleanup;
	}

	if (sepol_get_preserve_tunables(sh->sepolh) == 1) {
		FILE *touch;
		touch = fopen(path, "we");
		if (touch != NULL) {
			if (fclose(touch) != 0 && errno != EINTR) {
				ERR(sh,
				    "Error attempting to create preserve_tunable flag.");
				retval = -1;
				goto cleanup;
			}
		} else {
			ERR(sh,
			    "Error attempting to create preserve_tunable flag.");
			retval = -1;
			goto cleanup;
		}
	} else {
		if (remove(path) == -1 && errno != ENOENT) {
			ERR(sh, "Error removing the preserve_tunables flag.");
			retval = -1;
			goto cleanup;
		}
	}

	/*
	 * This is for systems that have already migrated with an older version
	 * of semanage_migrate_store. The older version did not copy
	 * policy.kern so the policy binary must be rebuilt here.
	 * This also ensures that any linked files that are required
	 * in order to skip re-linking are present; otherwise, we force
	 * a rebuild.
	 */
	for (i = 0; !do_rebuild && i < (int)ARRAY_SIZE(semanage_computed_files);
	     i++) {
		path = semanage_path(SEMANAGE_TMP, semanage_computed_files[i]);
		if (stat(path, &sb) != 0) {
			if (errno != ENOENT) {
				ERR(sh, "Unable to access %s.", path);
				retval = -1;
				goto cleanup;
			}

			do_rebuild = 1;
			break;
		}
	}

	/*
	 * The linked policy is written for the policy version that is
	 * configured at the time, and the kernel policy is made from it.
	 * If policy-version has changed since then, build the policy for
	 * the new version rather than install the stored one under the
	 * name of a version that it does not have, or whose version
	 * cannot be read.
	 */
	if (!do_rebuild) {
		unsigned int linked_vers;

		path = semanage_path_read(SEMANAGE_ACTIVE, SEMANAGE_LINKED);
		if (path &&
		    (semanage_policy_file_version(path, &linked_vers) != 0 ||
		     linked_vers != (unsigned int)sh->conf->policyvers))
			do_rebuild = 1;
	}

	if (do_rebuild || sh->check_ext_changes) {
		retval = semanage_get_active_modules(sh, &modinfos,
						     &num_modinfos);
		if (retval < 0) {
			goto cleanup;
		}

		/*
		 * No modules - nothing to rebuild. A policy cannot be built
		 * without modules, so module changes that leave none enabled
		 * cannot be committed: fail instead of silently dropping them.
		 */
		if (num_modinfos == 0) {
			if (sh->modules_modified) {
				ERR(sh,
				    "No enabled modules would remain, unable to commit module changes.");
				retval = -1;
			}
			goto cleanup;
		}

		extra = (struct extra_checksum_params){
			.disable_dontaudit =
				sepol_get_disable_dontaudit(sh->sepolh),
			.preserve_tunables =
				sepol_get_preserve_tunables(sh->sepolh),
			.target_platform = sh->conf->target_platform,
			.policyvers = sh->conf->policyvers,
			.handle_unknown = sh->conf->handle_unknown,
			.expand_check = sh->conf->expand_check,
			.multiple_decls = sh->conf->multiple_decls,
			.optimize_policy = sh->conf->optimize_policy,
		};
		retval = semanage_compile_hll_modules(
			sh, modinfos, num_modinfos, &extra, modules_checksum);
		if (retval < 0) {
			ERR(sh, "Failed to compile hll files into cil files.");
			goto cleanup;
		}

		if (!do_rebuild && sh->check_ext_changes) {
			retval =
				semanage_compare_checksum(sh, modules_checksum);
			if (retval < 0)
				goto cleanup;
			do_rebuild = retval;
		}

		retval = semanage_write_modules_checksum(sh, modules_checksum);
		if (retval < 0) {
			ERR(sh, "Failed to write module checksum file.");
			goto cleanup;
		}
	}

	/*
	 * If there were policy changes, or explicitly requested, or
	 * any required files are missing, rebuild the policy.
	 */
	if (do_rebuild) {
		/* =================== Module expansion =============== */

		retval = semanage_get_cil_paths(sh, modinfos, num_modinfos,
						&mod_filenames);
		if (retval < 0)
			goto cleanup;

		retval = semanage_verify_modules(sh, mod_filenames,
						 num_modinfos);
		if (retval < 0)
			goto cleanup;

		cil_db_init(&cildb);

		disable_dontaudit = sepol_get_disable_dontaudit(sh->sepolh);
		preserve_tunables = sepol_get_preserve_tunables(sh->sepolh);
		cil_set_disable_dontaudit(cildb, disable_dontaudit);
		cil_set_disable_neverallow(cildb, !(sh->conf->expand_check));
		cil_set_preserve_tunables(cildb, preserve_tunables);
		cil_set_target_platform(cildb, sh->conf->target_platform);
		cil_set_policy_version(cildb, sh->conf->policyvers);
		cil_set_multiple_decls(cildb, sh->conf->multiple_decls);

		if (sh->conf->handle_unknown != -1) {
			retval = cil_set_handle_unknown(
				cildb, sh->conf->handle_unknown);
			if (retval < 0)
				goto cleanup;
		}

		retval = semanage_load_files(sh, cildb, mod_filenames,
					     num_modinfos);
		if (retval < 0) {
			goto cleanup;
		}

		retval = cil_compile(cildb);
		if (retval < 0)
			goto cleanup;

		retval = cil_build_policydb(cildb, &out);
		if (retval < 0)
			goto cleanup;

		/* File Contexts */
		retval = cil_filecons_to_string(cildb, &fc_buffer,
						&fc_buffer_len);
		if (retval < 0)
			goto cleanup;

		/* Write the contexts (including template contexts) to a single file. */
		ofilename = semanage_path(SEMANAGE_TMP, SEMANAGE_FC_TMPL);
		if (ofilename == NULL) {
			retval = -1;
			goto cleanup;
		}
		retval = write_file(sh, ofilename, fc_buffer, fc_buffer_len);
		if (retval < 0)
			goto cleanup;

		/* Split complete and template file contexts into their separate files. */
		retval = semanage_split_fc(sh);
		if (retval < 0)
			goto cleanup;

		/* remove FC_TMPL now that it is now longer needed */
		unlink(semanage_path(SEMANAGE_TMP, SEMANAGE_FC_TMPL));

		pfcontexts->dtable->drop_cache(pfcontexts->dbase);

		/* SEUsers */
		retval = semanage_direct_update_seuser(sh, cildb);
		if (retval < 0)
			goto cleanup;

		/* User Extra */
		retval = semanage_direct_update_user_extra(sh, cildb);
		if (retval < 0)
			goto cleanup;

		cil_db_destroy(&cildb);

		/* Remove redundancies in binary policy if requested. */
		if (sh->conf->optimize_policy) {
			retval = sepol_policydb_optimize(out);
			if (retval < 0)
				goto cleanup;
		}

		/* Write the linked policy before merging local changes. */
		retval = semanage_write_policydb(sh, out, SEMANAGE_LINKED);
		if (retval < 0)
			goto cleanup;

		/* Run the linked policy verifier, if any. */
		retval = semanage_verify_linked(sh);
		if (retval < 0)
			goto cleanup;
	} else {
		/* Load the existing linked policy, w/o local changes */
		retval = sepol_policydb_create(&out);
		if (retval < 0)
			goto cleanup;

		retval = semanage_read_policydb(sh, out, SEMANAGE_LINKED);
		if (retval < 0)
			goto cleanup;

		path = semanage_path(SEMANAGE_TMP, SEMANAGE_SEUSERS_LINKED);
		if (stat(path, &sb) == 0) {
			retval = semanage_copy_file(
				sh, path,
				semanage_path(SEMANAGE_TMP,
					      SEMANAGE_STORE_SEUSERS),
				0, false);
			if (retval < 0)
				goto cleanup;
			pseusers->dtable->drop_cache(pseusers->dbase);
		} else if (errno == ENOENT) {
			/* The file does not exist */
			pseusers->dtable->clear(sh, pseusers->dbase);
		} else {
			ERR(sh, "Unable to access %s.", path);
			retval = -1;
			goto cleanup;
		}

		path = semanage_path(SEMANAGE_TMP, SEMANAGE_USERS_EXTRA_LINKED);
		if (stat(path, &sb) == 0) {
			retval = semanage_copy_file(
				sh, path,
				semanage_path(SEMANAGE_TMP,
					      SEMANAGE_USERS_EXTRA),
				0, false);
			if (retval < 0)
				goto cleanup;
			pusers_extra->dtable->drop_cache(pusers_extra->dbase);
		} else if (errno == ENOENT) {
			/* The file does not exist */
			pusers_extra->dtable->clear(sh, pusers_extra->dbase);
		} else {
			ERR(sh, "Unable to access %s.", path);
			retval = -1;
			goto cleanup;
		}
	}

	/*
	 * Determine what else needs to be done.
	 * We need to write the kernel policy if we are rebuilding
	 * or if any other policy component that lives in the kernel
	 * policy has been modified. We also want to force it when
	 * check_ext_changes was specified as the various dbases may have
	 * changes as well.
	 * We need to install the policy files if any of the managed files
	 * that live under /etc/selinux (kernel policy, seusers, file contexts)
	 * will be modified.
	 */
	do_write_kernel = do_rebuild | sh->check_ext_changes | ports_modified |
			  ibpkeys_modified | ibendports_modified |
			  bools->dtable->is_modified(bools->dbase) |
			  ifaces->dtable->is_modified(ifaces->dbase) |
			  nodes->dtable->is_modified(nodes->dbase) |
			  users->dtable->is_modified(users_base->dbase);
	do_install = do_write_kernel | seusers_modified | fcontexts_modified;

	/* The path substitutions that the transaction has set, see
	 * semanage_direct_set_fc_subs(). */
	path = semanage_final_path(SEMANAGE_FINAL_TMP, SEMANAGE_FC_SUBS);
	fc_subs_modified = (stat(path, &sb) == 0);
	if (!fc_subs_modified && errno != ENOENT) {
		ERR(sh, "Unable to access %s.", path);
		retval = -1;
		goto cleanup;
	}

	/* Attach our databases to the policydb we just created or loaded. */
	dbase_policydb_attach((dbase_policydb_t *)pusers_base->dbase, out);
	dbase_policydb_attach((dbase_policydb_t *)pports->dbase, out);
	dbase_policydb_attach((dbase_policydb_t *)pibpkeys->dbase, out);
	dbase_policydb_attach((dbase_policydb_t *)pibendports->dbase, out);
	dbase_policydb_attach((dbase_policydb_t *)pifaces->dbase, out);
	dbase_policydb_attach((dbase_policydb_t *)pbools->dbase, out);
	dbase_policydb_attach((dbase_policydb_t *)pnodes->dbase, out);

	/* Merge local changes */
	retval = semanage_base_merge_components(sh);
	if (retval < 0)
		goto cleanup;

	/* The join of the policy users may have been cached earlier in this
	 * transaction. Drop it, so that the validation of the local seusers
	 * and genhomedircon see the users just merged into its parts. */
	pusers->dtable->drop_cache(pusers->dbase);

	if (do_write_kernel) {
		/* Write new kernel policy. */
		retval =
			semanage_write_policydb(sh, out, SEMANAGE_STORE_KERNEL);
		if (retval < 0)
			goto cleanup;

		/* Run the kernel policy verifier, if any. */
		retval = semanage_verify_kernel(sh);
		if (retval < 0)
			goto cleanup;
	}

	/* ======= Post-process: Validate non-policydb components ===== */

	/* Validate local modifications to file contexts.
	 * Note: those are still cached, even though they've been
	 * merged into the main file_contexts. We won't check the
	 * large file_contexts - checked at compile time */
	if (do_rebuild || fcontexts_modified) {
		retval = semanage_fcontext_validate_local(sh, out);
		if (retval < 0)
			goto cleanup;
	}

	/* Validate local seusers against policy. A mapping can also become
	 * invalid because its user was modified. */
	if (do_rebuild || seusers_modified || users_modified) {
		retval = semanage_seuser_validate_local(sh, out);
		if (retval < 0)
			goto cleanup;
	}

	/* Validate local ports for overlap */
	if (do_rebuild || ports_modified) {
		retval = semanage_port_validate_local(sh);
		if (retval < 0)
			goto cleanup;
	}

	/* Validate local ibpkeys for overlap */
	if (do_rebuild || ibpkeys_modified) {
		retval = semanage_ibpkey_validate_local(sh);
		if (retval < 0)
			goto cleanup;
	}

	/* Validate local ibendports */
	if (do_rebuild || ibendports_modified) {
		retval = semanage_ibendport_validate_local(sh);
		if (retval < 0)
			goto cleanup;
	}
	/* ================== Write non-policydb components ========= */

	/* Commit changes to components */
	retval = semanage_commit_components(sh);
	if (retval < 0)
		goto cleanup;

	retval = semanage_copy_file(
		sh, semanage_path(SEMANAGE_TMP, SEMANAGE_STORE_KERNEL),
		semanage_final_path(SEMANAGE_FINAL_TMP, SEMANAGE_KERNEL),
		sh->conf->file_mode, false);
	if (retval < 0) {
		goto cleanup;
	}

	if (sh->conf->sort_local_fcontexts) {
		retval = semanage_sort_fc_file(
			sh,
			semanage_path_read(SEMANAGE_TMP,
					   SEMANAGE_STORE_FC_LOCAL),
			semanage_final_path(SEMANAGE_FINAL_TMP,
					    SEMANAGE_FC_LOCAL),
			sh->conf->file_mode);
	} else {
		retval = copy_file_if_exists(
			sh,
			semanage_path_read(SEMANAGE_TMP,
					   SEMANAGE_STORE_FC_LOCAL),
			semanage_final_path(SEMANAGE_FINAL_TMP,
					    SEMANAGE_FC_LOCAL),
			sh->conf->file_mode);
	}
	if (retval < 0) {
		goto cleanup;
	}

	retval = copy_file_if_exists(
		sh, semanage_path(SEMANAGE_TMP, SEMANAGE_STORE_FC),
		semanage_final_path(SEMANAGE_FINAL_TMP, SEMANAGE_FC),
		sh->conf->file_mode);
	if (retval < 0) {
		goto cleanup;
	}

	retval = copy_file_if_exists(
		sh, semanage_path(SEMANAGE_TMP, SEMANAGE_STORE_SEUSERS),
		semanage_final_path(SEMANAGE_FINAL_TMP, SEMANAGE_SEUSERS),
		sh->conf->file_mode);
	if (retval < 0) {
		goto cleanup;
	}

	/* run genhomedircon if its enabled, this should be the last operation
	 * which requires the out policydb */
	if (!sh->conf->disable_genhomedircon) {
		if (out) {
			if ((retval = semanage_genhomedircon(
				     sh, out, sh->conf->usepasswd,
				     sh->conf->ignoredirs)) != 0) {
				ERR(sh,
				    "semanage_genhomedircon returned error code %d.",
				    retval);
				goto cleanup;
			}
			/* file_contexts.homedirs was created in SEMANAGE_TMP store */
			retval = semanage_copy_file(
				sh,
				semanage_path(SEMANAGE_TMP,
					      SEMANAGE_STORE_FC_HOMEDIRS),
				semanage_final_path(SEMANAGE_FINAL_TMP,
						    SEMANAGE_FC_HOMEDIRS),
				sh->conf->file_mode, false);
			if (retval < 0) {
				goto cleanup;
			}
		}
	} else {
		WARN(sh, "WARNING: genhomedircon is disabled. \
                               See /etc/selinux/semanage.conf if you need to enable it.");
	}

	/* free out, if we don't free it before calling semanage_install_sandbox
	 * then fork() may fail on low memory machines */
	sepol_policydb_free(out);
	out = NULL;

	if (do_install) {
		retval = semanage_install_sandbox(sh, sh->do_reload);
	} else if (fc_subs_modified) {
		/* The policy is the one that is loaded, unless a load is
		 * still to be made: this commit does not make it, and
		 * leaves it for the next transaction. */
		do_reload = sh->do_reload;
		sh->do_reload = 0;
		retval = semanage_install_sandbox(sh, do_reload);
		sh->do_reload = do_reload;
	}

cleanup:
	for (i = 0; i < num_modinfos; i++) {
		semanage_module_info_destroy(sh, &modinfos[i]);
	}
	free(modinfos);

	for (i = 0; mod_filenames != NULL && i < num_modinfos; i++) {
		free(mod_filenames[i]);
	}

	/* Detach from policydb, so it can be freed */
	dbase_policydb_detach((dbase_policydb_t *)pusers_base->dbase);
	dbase_policydb_detach((dbase_policydb_t *)pports->dbase);
	dbase_policydb_detach((dbase_policydb_t *)pibpkeys->dbase);
	dbase_policydb_detach((dbase_policydb_t *)pibendports->dbase);
	dbase_policydb_detach((dbase_policydb_t *)pifaces->dbase);
	dbase_policydb_detach((dbase_policydb_t *)pnodes->dbase);
	dbase_policydb_detach((dbase_policydb_t *)pbools->dbase);

	/* The local users have been merged into the second part of the join, and
	 * the join has been cached again from that and the policydb. If the
	 * commit has failed, do not leave this to the next transaction. */
	pusers_extra->dtable->drop_cache(pusers_extra->dbase);
	pusers->dtable->drop_cache(pusers->dbase);

	free(mod_filenames);
	sepol_policydb_free(out);
	cil_db_destroy(&cildb);

	free(fc_buffer);

	/* Set commit_err so other functions can detect any errors. Note that
	 * retval > 0 will be the commit number.
	 */
	if (retval < 0) {
		sh->commit_err = retval;

		/* The transaction is over and nothing of it is in the store,
		 * whose commit number is unchanged: the cached records would
		 * pass for current, with the changes of this transaction.
		 * Drop them all, so that the handle reads the store again and
		 * its next commit does not write them. */
		for (i = 0; i < DBASE_COUNT; i++)
			sh->dbase[i].dtable->drop_cache(sh->dbase[i].dbase);
	}

	/* A commit that was made is not one that failed because of what it
	 * has left behind: the next transaction removes that when it
	 * begins, or does not begin. */
	if (semanage_remove_tmps(sh) != 0 && retval >= 0)
		WARN(sh, "The commit is made all the same.");

	semanage_release_trans_lock(sh);
	umask(mask);

	return retval;
}

/* Writes a module to the sandbox's module directory, overwriting any
 * previous module stored within.  Note that module data are not
 * free()d by this function; caller is responsible for deallocating it
 * if necessary.  Returns 0 on success, -1 if out of memory, -2 if the
 * data does not represent a valid module file, -3 if error while
 * writing file. */
static int semanage_direct_install(semanage_handle_t *sh, char *data,
				   size_t data_len, const char *module_name,
				   const char *lang_ext)
{
	int status = 0;
	int ret = 0;

	semanage_module_info_t modinfo;
	ret = semanage_module_info_init(sh, &modinfo);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_info_set_priority(sh, &modinfo, sh->priority);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_info_set_name(sh, &modinfo, module_name);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_info_set_lang_ext(sh, &modinfo, lang_ext);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_info_set_enabled(sh, &modinfo, -1);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	status = semanage_direct_install_info(sh, &modinfo, data, data_len);

cleanup:

	semanage_module_info_destroy(sh, &modinfo);

	return status;
}

/* Attempts to link a module to the sandbox's module directory, unlinking any
 * previous module stored within.  Returns 0 on success, -1 if out of memory, -2 if the
 * data does not represent a valid module file, -3 if error while
 * writing file. */

static int semanage_direct_install_file(semanage_handle_t *sh,
					const char *install_filename)
{
	int retval = -1;
	char *path = NULL;
	char *filename;
	const char *lang_ext = NULL;
	char *module_name = NULL;
	char *separator;
	char *version = NULL;
	struct file_contents contents = {};

	retval = map_compressed_file(sh, install_filename, &contents);
	if (retval < 0) {
		ERR(sh, "Unable to read file %s.", install_filename);
		goto cleanup;
	}

	path = strdup(install_filename);
	if (path == NULL) {
		ERR(sh, "No memory available for strdup.");
		retval = -1;
		goto cleanup;
	}

	filename = basename(path);

	if (contents.compressed) {
		separator = strrchr(filename, '.');
		if (separator == NULL) {
			ERR(sh,
			    "Compressed module does not have a valid extension.");
			retval = -1;
			goto cleanup;
		}
		*separator = '\0';
		lang_ext = separator + 1;
	}

	separator = strrchr(filename, '.');
	if (separator == NULL) {
		if (lang_ext == NULL) {
			ERR(sh, "Module does not have a valid extension.");
			retval = -1;
			goto cleanup;
		}
	} else {
		*separator = '\0';
		lang_ext = separator + 1;
	}

	if (strcasecmp(lang_ext, "pp") == 0) {
		retval = parse_module_headers(sh, contents.data, contents.len,
					      &module_name, &version);
		free(version);
		if (retval != 0)
			goto cleanup;
	}

	if (module_name == NULL) {
		module_name = strdup(filename);
		if (module_name == NULL) {
			ERR(sh, "No memory available for module_name.");
			retval = -1;
			goto cleanup;
		}
	} else if (strcmp(module_name, filename) != 0) {
		ERR(sh,
		    "Warning: SELinux userspace will refer to the module from %s as %s rather than %s.",
		    install_filename, module_name, filename);
	}

	retval = semanage_direct_install(sh, contents.data, contents.len,
					 module_name, lang_ext);

cleanup:
	unmap_compressed_file(&contents);
	free(module_name);
	free(path);

	return retval;
}

static int semanage_direct_extract(semanage_handle_t *sh,
				   semanage_module_key_t *modkey,
				   int extract_cil, void **mapped_data,
				   size_t *data_len,
				   semanage_module_info_t **modinfo)
{
	char module_path[PATH_MAX];
	char input_file[PATH_MAX];
	enum semanage_module_path_type file_type;
	int rc = -1;
	semanage_module_info_t *_modinfo = NULL;
	struct stat sb;
	struct file_contents contents = {};

	/* get path of module */
	rc = semanage_module_find_path(sh,
				       (const semanage_module_info_t *)modkey,
				       SEMANAGE_MODULE_PATH_NAME, module_path,
				       sizeof(module_path));
	if (rc != 0) {
		goto cleanup;
	}

	if (stat(module_path, &sb) != 0) {
		ERR(sh, "Unable to access %s.", module_path);
		rc = -1;
		goto cleanup;
	}

	rc = semanage_module_get_module_info(sh, modkey, &_modinfo);
	if (rc != 0) {
		goto cleanup;
	}

	if (semanage_ro_root_count() > 0 &&
	    orphan_cil_cache(sh, _modinfo) != 0) {
		rc = -1;
		goto cleanup;
	}

	if (extract_cil || strcmp(_modinfo->lang_ext, "cil") == 0) {
		file_type = SEMANAGE_MODULE_PATH_CIL;
	} else {
		file_type = SEMANAGE_MODULE_PATH_HLL;
	}

	/* get path of what to extract */
	rc = semanage_module_find_path(sh, _modinfo, file_type, input_file,
				       sizeof(input_file));
	if (rc != 0) {
		goto cleanup;
	}

	if (extract_cil == 1 && strcmp(_modinfo->lang_ext, "cil")) {
		int external_hll = semanage_module_external_hll(sh, _modinfo);
		int missing = (stat(input_file, &sb) != 0);

		if (external_hll < 0 || (missing && errno != ENOENT)) {
			ERR(sh, "Unable to access %s.", input_file);
			rc = -1;
			goto cleanup;
		}

		if (external_hll || missing) {
			rc = semanage_compile_module(sh, _modinfo, NULL);
			if (rc < 0)
				goto cleanup;
			rc = semanage_module_get_path(sh, _modinfo, file_type,
						      input_file,
						      sizeof(input_file));
			if (rc != 0)
				goto cleanup;
		}
	}

	rc = map_compressed_file(sh, input_file, &contents);
	if (rc < 0) {
		ERR(sh, "Error mapping file: %s", input_file);
		goto cleanup;
	}

	/* The API promises an mmap'ed pointer */
	if (contents.compressed) {
		*mapped_data = mmap(NULL, contents.len, PROT_READ | PROT_WRITE,
				    MAP_PRIVATE | MAP_ANONYMOUS, 0, 0);
		if (*mapped_data == MAP_FAILED) {
			ERR(sh, "Unable to map memory");
			rc = -1;
			goto cleanup;
		}
		memcpy(*mapped_data, contents.data, contents.len);
		free(contents.data);
	} else {
		*mapped_data = contents.data;
	}

	*modinfo = _modinfo;
	*data_len = contents.len;

cleanup:
	if (rc != 0) {
		unmap_compressed_file(&contents);
		semanage_module_info_destroy(sh, _modinfo);
		free(_modinfo);
	}

	return rc;
}

/* Removes a module from the sandbox.  Returns 0 on success, -1 if out
 * of memory, -2 if module not found or could not be removed. */
static int semanage_direct_remove(semanage_handle_t *sh, char *module_name)
{
	int status = 0;
	int ret = 0;

	semanage_module_key_t modkey;
	ret = semanage_module_key_init(sh, &modkey);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_key_set_priority(sh, &modkey, sh->priority);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_key_set_name(sh, &modkey, module_name);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	status = semanage_direct_remove_key(sh, &modkey);

cleanup:
	semanage_module_key_destroy(sh, &modkey);
	return status;
}

/* Allocate an array of module_info structures for each readable
 * module within the store.  Note that if the calling program has
 * already begun a transaction then this function will get a list of
 * modules within the sandbox.	The caller is responsible for calling
 * semanage_module_info_datum_destroy() on each element of the array
 * as well as free()ing the entire list.
 */
static int semanage_direct_list(semanage_handle_t *sh,
				semanage_module_info_t **modinfo,
				int *num_modules)
{
	int i, retval = -1;
	*modinfo = NULL;
	*num_modules = 0;

	/* get the read lock when reading from the active
	   (non-transaction) directory */
	if (!sh->is_in_transaction)
		if (semanage_get_active_lock(sh) < 0)
			return -1;

	if (semanage_get_active_modules(sh, modinfo, num_modules) == -1) {
		goto cleanup;
	}

	retval = semanage_direct_get_serial(sh);

cleanup:
	if (retval < 0) {
		for (i = 0; i < *num_modules; i++)
			semanage_module_info_destroy(sh, &(*modinfo)[i]);
		free(*modinfo);
		*modinfo = NULL;
		*num_modules = 0;
	}

	if (!sh->is_in_transaction) {
		semanage_release_active_lock(sh);
	}
	return retval;
}

static int semanage_direct_get_enabled(semanage_handle_t *sh,
				       const semanage_module_key_t *modkey,
				       int *enabled)
{
	assert(sh);
	assert(modkey);
	assert(enabled);

	int status = 0;
	int ret = 0;

	semanage_module_info_t *modinfo = NULL;

	/* get module info */
	ret = semanage_module_get_module_info(sh, modkey, &modinfo);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	*enabled = modinfo->enabled;

cleanup:
	semanage_module_info_destroy(sh, modinfo);
	free(modinfo);

	return status;
}

/*
 * A read-only store may carry a disabled marker for the module, which the
 * writable store cannot override. Returns 0 if there is none, and -1 if the
 * module cannot be enabled or if this cannot be determined.
 */
static int semanage_check_can_enable(semanage_handle_t *sh,
				     const semanage_module_info_t *modinfo)
{
	char fn[PATH_MAX];
	int ret;

	ret = semanage_module_find_disabled(sh, modinfo, 1, fn, sizeof(fn));
	if (ret > 0) {
		errno = 0;
		ERR(sh,
		    "Module %s is disabled by the read-only store at %s and cannot be enabled here.",
		    modinfo->name, fn);
	}

	return ret == 0 ? 0 : -1;
}

static int semanage_direct_set_enabled(semanage_handle_t *sh,
				       const semanage_module_key_t *modkey,
				       int enabled)
{
	assert(sh);
	assert(modkey);

	int status = 0;
	int ret = 0;

	char fn[PATH_MAX];
	const char *path = NULL;
	FILE *fp = NULL;
	semanage_module_info_t *modinfo = NULL;
	mode_t mask;

	/* check transaction */
	if (!sh->is_in_transaction) {
		if (semanage_begin_transaction(sh) < 0) {
			status = -1;
			goto cleanup;
		}
	}

	/* validate name */
	ret = semanage_module_validate_name(modkey->name);
	if (ret != 0) {
		errno = 0;
		ERR(sh, "Name %s is invalid.", modkey->name);
		status = -1;
		goto cleanup;
	}

	/* validate enabled */
	ret = semanage_module_validate_enabled(enabled);
	if (ret != 0) {
		errno = 0;
		ERR(sh, "Enabled status %d is invalid.", enabled);
		status = -1;
		goto cleanup;
	}

	/* check for disabled path, create if missing */
	path = semanage_path(SEMANAGE_TMP, SEMANAGE_MODULES_DISABLED);

	ret = semanage_mkdir(sh, path);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	/* get module info */
	ret = semanage_module_get_module_info(sh, modkey, &modinfo);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	/* get module disabled file */
	ret = semanage_module_get_path(
		sh, modinfo, SEMANAGE_MODULE_PATH_DISABLED, fn, sizeof(fn));
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	switch (enabled) {
	case 0: /* disable the module */
		mask = umask(0077);
		fp = fopen(fn, "we");
		umask(mask);

		if (fp == NULL) {
			ERR(sh, "Unable to disable module %s", modkey->name);
			status = -1;
			goto cleanup;
		}

		ret = fclose(fp);
		fp = NULL;
		if (ret != 0 && errno != EINTR) {
			ERR(sh, "Unable to close disabled file for module %s",
			    modkey->name);
			status = -1;
			goto cleanup;
		}

		break;
	case 1: /* enable the module */
		/*
		 * Check this first: if the module cannot be enabled, the
		 * marker in the writable store has to stay.
		 */
		ret = semanage_check_can_enable(sh, modinfo);
		if (ret != 0) {
			status = -1;
			goto cleanup;
		}

		if (unlink(fn) < 0) {
			if (errno != ENOENT) {
				ERR(sh, "Unable to enable module %s",
				    modkey->name);
				status = -1;
				goto cleanup;
			} else {
				/* module already enabled */
				errno = 0;
			}
		}

		break;
	case -1: /* warn about ignored setting to default */
		WARN(sh, "Setting module %s to 'default' state has no effect",
		     modkey->name);
		break;
	}

cleanup:
	semanage_module_info_destroy(sh, modinfo);
	free(modinfo);

	if (fp != NULL)
		fclose(fp);
	return status;
}

int semanage_direct_access_check(semanage_handle_t *sh)
{
	if (semanage_check_init(sh, sh->conf->store_root_path))
		return -1;

	return semanage_store_access_check();
}

int semanage_direct_mls_enabled(semanage_handle_t *sh)
{
	sepol_policydb_t *p = NULL;
	int retval;

	retval = sepol_policydb_create(&p);
	if (retval < 0)
		goto cleanup;

	retval = semanage_read_policydb(sh, p, SEMANAGE_STORE_KERNEL);
	if (retval < 0)
		goto cleanup;

	retval = sepol_policydb_mls_enabled(p);
cleanup:
	sepol_policydb_free(p);
	return retval;
}

static int semanage_direct_get_module_info(semanage_handle_t *sh,
					   const semanage_module_key_t *modkey,
					   semanage_module_info_t **modinfo)
{
	assert(sh);
	assert(modkey);
	assert(modinfo);

	int status = 0;
	int ret = 0;

	char fn[PATH_MAX];
	FILE *fp = NULL;
	size_t size = 0;
	char *tmp = NULL;

	int i = 0;

	semanage_module_info_t *modinfos = NULL;
	int modinfos_len = 0;
	const semanage_module_info_t *highest = NULL;

	/* check module name */
	ret = semanage_module_validate_name(modkey->name);
	if (ret < 0) {
		errno = 0;
		ERR(sh, "Name %s is invalid.", modkey->name);
		status = -1;
		goto cleanup;
	}

	/* if priority == 0, then find the highest priority available */
	if (modkey->priority == 0) {
		ret = semanage_direct_list_all(sh, &modinfos, &modinfos_len);
		if (ret != 0) {
			status = -1;
			goto cleanup;
		}

		for (i = 0; i < modinfos_len; i++) {
			ret = strcmp(modinfos[i].name, modkey->name);
			if (ret == 0) {
				highest = &modinfos[i];
				break;
			}
		}

		if (highest == NULL) {
			status = -1;
			goto cleanup;
		}

		ret = semanage_module_info_create(sh, modinfo);
		if (ret != 0) {
			status = -1;
			goto cleanup;
		}

		ret = semanage_module_info_clone(sh, highest, *modinfo);
		if (ret != 0) {
			status = -1;
		}

		/* skip to cleanup, module was found */
		goto cleanup;
	}

	/* check module priority */
	ret = semanage_module_validate_priority(modkey->priority);
	if (ret != 0) {
		errno = 0;
		ERR(sh, "Priority %d is invalid.", modkey->priority);
		status = -1;
		goto cleanup;
	}

	/* copy in key values */
	ret = semanage_module_info_create(sh, modinfo);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_info_set_priority(sh, *modinfo, modkey->priority);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_info_set_name(sh, *modinfo, modkey->name);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	/* lookup module ext */
	ret = semanage_module_find_path(
		sh, *modinfo, SEMANAGE_MODULE_PATH_LANG_EXT, fn, sizeof(fn));
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	fp = fopen(fn, "re");

	if (fp == NULL) {
		ERR(sh, "Unable to open %s module lang ext file at %s.",
		    (*modinfo)->name, fn);
		status = -1;
		goto cleanup;
	}

	/* set module ext */
	if (getline(&tmp, &size, fp) < 0) {
		ERR(sh, "Unable to read %s module lang ext file.",
		    (*modinfo)->name);
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_info_set_lang_ext(sh, *modinfo, tmp);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}
	free(tmp);
	tmp = NULL;

	if (fclose(fp) != 0 && errno != EINTR) {
		fp = NULL;
		ERR(sh, "Unable to close %s module lang ext file.",
		    (*modinfo)->name);
		status = -1;
		goto cleanup;
	}

	fp = NULL;

	/* lookup enabled/disabled status */
	ret = semanage_module_find_disabled(sh, *modinfo, 0, fn, sizeof(fn));
	if (ret < 0) {
		status = -1;
		goto cleanup;
	}

	/* set enabled/disabled status */
	ret = semanage_module_info_set_enabled(sh, *modinfo, !ret);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

cleanup:
	free(tmp);

	if (modinfos != NULL) {
		for (i = 0; i < modinfos_len; i++) {
			semanage_module_info_destroy(sh, &modinfos[i]);
		}
		free(modinfos);
	}

	if (fp != NULL)
		fclose(fp);
	return status;
}

static int semanage_priorities_filename_select(const struct dirent *d)
{
	if (d->d_name[0] == '.' || strcmp(d->d_name, "disabled") == 0)
		return 0;
	return 1;
}

static int semanage_modules_filename_select(const struct dirent *d)
{
	if (d->d_name[0] == '.')
		return 0;
	return 1;
}

struct raw_module {
	uint16_t priority;
	char *name;
};

static int raw_module_cmp(const void *a, const void *b)
{
	const struct raw_module *ra = a, *rb = b;

	if (ra->priority != rb->priority)
		return (int)rb->priority - (int)ra->priority;
	return strcmp(ra->name, rb->name);
}

static void free_scandir_result(struct dirent **entries, int n)
{
	int i;

	for (i = 0; i < n; i++)
		free(entries[i]);
	free(entries);
}

static int semanage_scan_modules_root(semanage_handle_t *sh,
				      const char *toplevel,
				      struct raw_module **raw, int *raw_len)
{
	struct dirent **priorities = NULL, **modules = NULL;
	int priorities_len, modules_len;
	char priority_path[PATH_MAX];
	uint16_t priority;
	int i, j, status = 0;
	void *tmp;

	priorities_len = scandir(toplevel, &priorities,
				 semanage_priorities_filename_select,
				 versionsort);
	if (priorities_len < 0) {
		if (errno == ENOENT)
			return 0;
		ERR(sh, "Error while scanning directory %s.", toplevel);
		return -1;
	}

	for (i = 0; i < priorities_len; i++) {
		if (semanage_string_to_priority(priorities[i]->d_name,
						&priority)) {
			status = -1;
			break;
		}

		snprintf(priority_path, sizeof(priority_path), "%s/%s",
			 toplevel, priorities[i]->d_name);
		modules_len = scandir(priority_path, &modules,
				      semanage_modules_filename_select,
				      versionsort);
		if (modules_len < 0) {
			ERR(sh, "Error while scanning directory %s.",
			    priority_path);
			status = -1;
			break;
		}
		if (modules_len == 0) {
			free(modules);
			modules = NULL;
			continue;
		}

		tmp = realloc(*raw,
			      sizeof(**raw) * ((size_t)*raw_len + modules_len));
		if (tmp == NULL) {
			ERR(sh, "Error allocating memory for module list.");
			free_scandir_result(modules, modules_len);
			status = -1;
			break;
		}
		*raw = tmp;

		for (j = 0; j < modules_len; j++) {
			(*raw)[*raw_len].priority = priority;
			(*raw)[*raw_len].name = strdup(modules[j]->d_name);
			if ((*raw)[*raw_len].name == NULL) {
				ERR(sh, "Out of memory.");
				status = -1;
				break;
			}
			(*raw_len)++;
		}

		free_scandir_result(modules, modules_len);
		modules = NULL;
		if (status)
			break;
	}

	free_scandir_result(priorities, priorities_len);
	return status;
}

/*
 * Get the enabled status that a module of this name has before it is
 * installed again: 0 or 1, or -1 if there is none. Returns 0 on success, -1 on
 * error.
 *
 * Only look at the names in the stores. The metadata of the module can be
 * missing or damaged, and installing the module is the way to repair it.
 */
static int semanage_installed_status(semanage_handle_t *sh, const char *name,
				     int *enabled)
{
	struct raw_module *raw = NULL;
	int raw_len = 0, found = 0, status = -1;
	unsigned int r;
	int disabled;
	char fn[PATH_MAX];
	semanage_module_info_t modinfo;

	*enabled = -1;

	if (semanage_module_info_init(sh, &modinfo) != 0)
		return -1;

	if (semanage_scan_modules_root(sh,
				       semanage_path(sh->is_in_transaction ?
							     SEMANAGE_TMP :
							     SEMANAGE_ACTIVE,
						     SEMANAGE_MODULES),
				       &raw, &raw_len) != 0)
		goto cleanup;

	for (r = 0; r < semanage_ro_root_count(); r++) {
		if (semanage_scan_modules_root(
			    sh, semanage_ro_active_path(r, SEMANAGE_MODULES),
			    &raw, &raw_len) != 0)
			goto cleanup;
	}

	for (int i = 0; i < raw_len && !found; i++)
		found = !strcmp(raw[i].name, name);

	if (found) {
		if (semanage_module_info_set_name(sh, &modinfo, name) != 0)
			goto cleanup;
		disabled = semanage_module_find_disabled(sh, &modinfo, 0, fn,
							 sizeof(fn));
		if (disabled < 0)
			goto cleanup;
		*enabled = !disabled;
	}

	status = 0;

cleanup:
	for (int i = 0; i < raw_len; i++)
		free(raw[i].name);
	free(raw);
	semanage_module_info_destroy(sh, &modinfo);
	return status;
}

static int
semanage_direct_set_module_info(semanage_handle_t *sh,
				const semanage_module_info_t *modinfo)
{
	int status = 0;
	int ret = 0;

	char fn[PATH_MAX];
	const char *path = NULL;
	int enabled = 0;

	semanage_module_key_t modkey;
	ret = semanage_module_key_init(sh, &modkey);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	/* check transaction */
	if (!sh->is_in_transaction) {
		if (semanage_begin_transaction(sh) < 0) {
			status = -1;
			goto cleanup;
		}
	}

	/* validate module */
	ret = semanage_module_info_validate(modinfo);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_key_set_name(sh, &modkey, modinfo->name);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	enabled = modinfo->enabled;
	if (enabled == -1) {
		/*
		 * Keep the status of a module that is already installed. Look
		 * before the module is written below: afterwards there is
		 * always one, and it would inherit a stale disabled file left
		 * behind by a module that no longer exists in any store.
		 */
		ret = semanage_installed_status(sh, modinfo->name, &enabled);
		if (ret != 0) {
			status = -1;
			goto cleanup;
		}

		/* default to enabled */
		if (enabled == -1)
			enabled = 1;
	}

	/*
	 * semanage_module_set_enabled() below fails if the status cannot be
	 * determined or the module cannot be enabled. Find out before anything
	 * is written: what is left of the module would be taken for an
	 * installed one if the transaction goes on.
	 */
	ret = semanage_module_find_disabled(sh, modinfo, 0, fn, sizeof(fn));
	if (ret < 0 ||
	    (enabled == 1 && semanage_check_can_enable(sh, modinfo) != 0)) {
		status = -1;
		goto cleanup;
	}

	sh->modules_modified = 1;

	/* check for modules path, create if missing */
	path = semanage_path(SEMANAGE_TMP, SEMANAGE_MODULES);

	ret = semanage_mkdir(sh, path);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	/* write priority */
	ret = semanage_module_get_path(
		sh, modinfo, SEMANAGE_MODULE_PATH_PRIORITY, fn, sizeof(fn));
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_mkdir(sh, fn);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	/* write name */
	ret = semanage_module_get_path(sh, modinfo, SEMANAGE_MODULE_PATH_NAME,
				       fn, sizeof(fn));
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_mkdir(sh, fn);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	/* write ext */
	ret = semanage_direct_write_langext(sh, modinfo->lang_ext, modinfo);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	/* write enabled/disabled status */

	/* check for disabled path, create if missing */
	path = semanage_path(SEMANAGE_TMP, SEMANAGE_MODULES_DISABLED);

	ret = semanage_mkdir(sh, path);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_get_path(
		sh, modinfo, SEMANAGE_MODULE_PATH_DISABLED, fn, sizeof(fn));
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_set_enabled(sh, &modkey, enabled);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

cleanup:
	semanage_module_key_destroy(sh, &modkey);

	return status;
}

static int semanage_direct_list_all(semanage_handle_t *sh,
				    semanage_module_info_t **modinfos,
				    int *modinfos_len)
{
	assert(sh);
	assert(modinfos);
	assert(modinfos_len);

	int status = 0;
	int ret = 0;

	int i = 0;
	unsigned int r;

	struct raw_module *raw = NULL;
	int raw_len = 0;

	*modinfos = NULL;
	*modinfos_len = 0;

	semanage_module_info_t *modinfo_tmp = NULL;

	semanage_module_info_t modinfo;
	ret = semanage_module_info_init(sh, &modinfo);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	/*
	 * Collect (priority, name) from the writable store and every
	 * read-only fallback root. A missing modules directory in
	 * any root contributes nothing rather than failing the listing.
	 */
	status = semanage_scan_modules_root(
		sh,
		semanage_path(sh->is_in_transaction ? SEMANAGE_TMP :
						      SEMANAGE_ACTIVE,
			      SEMANAGE_MODULES),
		&raw, &raw_len);
	if (status)
		goto cleanup;

	for (r = 0; r < semanage_ro_root_count(); r++) {
		status = semanage_scan_modules_root(
			sh, semanage_ro_active_path(r, SEMANAGE_MODULES), &raw,
			&raw_len);
		if (status)
			goto cleanup;
	}

	if (raw_len == 0)
		goto cleanup;

	/*
	 * Sort by (priority descending, name ascending) so
	 * semanage_get_active_modules() still sees the highest priority
	 * first for each name. Duplicates are adjacent after the sort;
	 * get_module_info() resolve them to the first-existing root via
	 * semanage_module_find_path(), so which duplicate we keep is
	 * immaterial.
	 */
	qsort(raw, raw_len, sizeof(*raw), raw_module_cmp);

	*modinfos = calloc(raw_len, sizeof(**modinfos));
	if (*modinfos == NULL) {
		ERR(sh, "Error allocating memory for module array.");
		status = -1;
		goto cleanup;
	}

	for (i = 0; i < raw_len; i++) {
		if (i > 0 && raw[i].priority == raw[i - 1].priority &&
		    strcmp(raw[i].name, raw[i - 1].name) == 0)
			continue;

		ret = semanage_module_info_set_priority(sh, &modinfo,
							raw[i].priority);
		if (ret != 0) {
			status = -1;
			goto cleanup;
		}

		ret = semanage_module_info_set_name(sh, &modinfo, raw[i].name);
		if (ret != 0) {
			status = -1;
			goto cleanup;
		}

		if (semanage_ro_root_count() > 0) {
			ret = orphan_cil_cache(sh, &modinfo);
			if (ret < 0) {
				status = -1;
				goto cleanup;
			}
			if (ret)
				continue;
		}

		ret = semanage_direct_get_module_info(
			sh, (const semanage_module_key_t *)(&modinfo),
			&modinfo_tmp);
		if (ret != 0) {
			status = -1;
			goto cleanup;
		}

		ret = semanage_module_info_init(sh,
						&((*modinfos)[*modinfos_len]));
		if (ret != 0) {
			status = -1;
			goto cleanup;
		}

		ret = semanage_module_info_clone(sh, modinfo_tmp,
						 &((*modinfos)[*modinfos_len]));
		if (ret != 0) {
			status = -1;
			goto cleanup;
		}

		semanage_module_info_destroy(sh, modinfo_tmp);
		free(modinfo_tmp);
		modinfo_tmp = NULL;

		*modinfos_len += 1;
	}

cleanup:
	semanage_module_info_destroy(sh, &modinfo);

	for (i = 0; i < raw_len; i++)
		free(raw[i].name);
	free(raw);

	semanage_module_info_destroy(sh, modinfo_tmp);
	free(modinfo_tmp);

	if (status != 0) {
		for (i = 0; i < *modinfos_len; i++)
			semanage_module_info_destroy(sh, &(*modinfos)[i]);
		free(*modinfos);
		*modinfos = NULL;
		*modinfos_len = 0;
	}

	return status;
}

static int semanage_direct_install_info(semanage_handle_t *sh,
					const semanage_module_info_t *modinfo,
					char *data, size_t data_len)
{
	assert(sh);
	assert(modinfo);
	assert(data);

	int status = 0;
	int ret = 0;
	int type;
	int enabled;

	char path[PATH_MAX];
	mode_t mask = umask(0077);

	semanage_module_info_t *higher_info = NULL;
	semanage_module_key_t higher_key;
	ret = semanage_module_key_init(sh, &higher_key);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	/* validate module info */
	ret = semanage_module_info_validate(modinfo);
	if (ret != 0) {
		ERR(sh, "%s failed module validation.", modinfo->name);
		status = -2;
		goto cleanup;
	}

	/* Check for higher priority module and warn if there is one as
	 * it will override the module currently being installed.
	 */
	ret = semanage_module_key_set_name(sh, &higher_key, modinfo->name);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_direct_get_module_info(sh, &higher_key, &higher_info);
	if (ret == 0) {
		if (higher_info->priority > modinfo->priority) {
			errno = 0;
			WARN(sh,
			     "A higher priority %s module exists at priority %d and will override the module currently being installed at priority %d.",
			     modinfo->name, higher_info->priority,
			     modinfo->priority);
		} else if (higher_info->priority < modinfo->priority) {
			errno = 0;
			INFO(sh,
			     "Overriding %s module at lower priority %d with module at priority %d.",
			     modinfo->name, higher_info->priority,
			     modinfo->priority);
		}
	}

	if (modinfo->enabled == -1) {
		ret = semanage_installed_status(sh, modinfo->name, &enabled);
		if (ret != 0) {
			status = -2;
			goto cleanup;
		}
		if (enabled == 0) {
			errno = 0;
			WARN(sh,
			     "%s module will be disabled after install as there is a disabled instance of this module present in the system.",
			     modinfo->name);
		}
	}

	/* set module meta data */
	ret = semanage_direct_set_module_info(sh, modinfo);
	if (ret != 0) {
		status = -2;
		goto cleanup;
	}

	/* install module source file */
	if (!strcasecmp(modinfo->lang_ext, "cil")) {
		type = SEMANAGE_MODULE_PATH_CIL;
	} else {
		type = SEMANAGE_MODULE_PATH_HLL;
	}
	ret = semanage_module_get_path(sh, modinfo, type, path, sizeof(path));
	if (ret != 0) {
		status = -3;
		goto cleanup;
	}

	ret = write_compressed_file(sh, path, data, data_len);
	if (ret < 0) {
		ERR(sh, "Error while writing to %s.", path);
		status = -3;
		goto cleanup;
	}

	/* if this is an HLL, delete the CIL cache if it exists so it will get recompiled */
	if (type == SEMANAGE_MODULE_PATH_HLL) {
		ret = semanage_module_get_path(sh, modinfo,
					       SEMANAGE_MODULE_PATH_CIL, path,
					       sizeof(path));
		if (ret != 0) {
			status = -3;
			goto cleanup;
		}

		ret = unlink(path);
		if (ret != 0 && errno != ENOENT) {
			ERR(sh, "Error while removing cached CIL file %s.",
			    path);
			status = -3;
			goto cleanup;
		}
	}

cleanup:
	semanage_module_key_destroy(sh, &higher_key);
	semanage_module_info_destroy(sh, higher_info);
	free(higher_info);
	umask(mask);

	return status;
}

static int semanage_direct_remove_key(semanage_handle_t *sh,
				      const semanage_module_key_t *modkey)
{
	assert(sh);
	assert(modkey);

	int status = 0;
	int ret = 0;

	char path[PATH_MAX];
	semanage_module_info_t *modinfo = NULL;

	semanage_module_key_t modkey_tmp;
	ret = semanage_module_key_init(sh, &modkey_tmp);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	/* validate module key */
	ret = semanage_module_validate_priority(modkey->priority);
	if (ret != 0) {
		errno = 0;
		ERR(sh, "Priority %d is invalid.", modkey->priority);
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_validate_name(modkey->name);
	if (ret != 0) {
		errno = 0;
		ERR(sh, "Name %s is invalid.", modkey->name);
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_key_set_name(sh, &modkey_tmp, modkey->name);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	/* get module path */
	ret = semanage_module_get_path(sh,
				       (const semanage_module_info_t *)modkey,
				       SEMANAGE_MODULE_PATH_NAME, path,
				       sizeof(path));
	if (ret != 0) {
		status = -2;
		goto cleanup;
	}

	/*
	 * A module that lives only in a read-only store has nothing to
	 * remove in the writable one; disabling is the closest equivalent.
	 * Removing a writable-store copy that shadows a read-only one is
	 * still allowed and simply un-shadows the vendor module.
	 * Only lang_ext marks such a copy: a writable directory without it
	 * merely caches the CIL compiled from a read-only HLL module.
	 */
	if (semanage_ro_root_count() > 0) {
		char lang_ext[PATH_MAX];
		char ro_path[PATH_MAX];

		ret = semanage_module_get_path(
			sh, (const semanage_module_info_t *)modkey,
			SEMANAGE_MODULE_PATH_LANG_EXT, lang_ext,
			sizeof(lang_ext));
		if (ret != 0) {
			status = -2;
			goto cleanup;
		}

		if (access(lang_ext, F_OK) != 0 &&
		    semanage_module_find_path(
			    sh, (const semanage_module_info_t *)modkey,
			    SEMANAGE_MODULE_PATH_LANG_EXT, ro_path,
			    sizeof(ro_path)) == 0 &&
		    access(ro_path, F_OK) == 0) {
			errno = 0;
			ERR(sh,
			    "Module %s at priority %d is provided by the read-only store at %s and cannot be removed; use -d to disable it.",
			    modkey->name, modkey->priority, dirname(ro_path));
			status = -2;
			goto cleanup;
		}
	}

	/* remove directory */
	ret = semanage_remove_directory(path);
	if (ret != 0) {
		ERR(sh, "Unable to remove module %s at priority %d.",
		    modkey->name, modkey->priority);
		status = -2;
		goto cleanup;
	}

	/* check if its the last module at any priority */
	ret = semanage_module_get_module_info(sh, &modkey_tmp, &modinfo);
	if (ret != 0) {
		/* info that no other module will override */
		errno = 0;
		INFO(sh,
		     "Removing last %s module (no other %s module exists at another priority).",
		     modkey->name, modkey->name);

		/* remove disabled status file */
		ret = semanage_module_get_path(
			sh, (const semanage_module_info_t *)modkey,
			SEMANAGE_MODULE_PATH_DISABLED, path, sizeof(path));
		if (ret != 0) {
			status = -1;
			goto cleanup;
		}

		ret = unlink(path);
		if (ret != 0 && errno != ENOENT) {
			status = -1;
			goto cleanup;
		}
	} else {
		/* if a lower priority module is going to become active */
		if (modkey->priority > modinfo->priority) {
			/* inform what the new active module will be */
			errno = 0;
			INFO(sh, "%s module at priority %d is now active.",
			     modinfo->name, modinfo->priority);
		}
	}

cleanup:
	semanage_module_key_destroy(sh, &modkey_tmp);

	semanage_module_info_destroy(sh, modinfo);
	free(modinfo);

	return status;
}
