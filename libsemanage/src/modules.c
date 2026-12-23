/* Author: Joshua Brindle <jbrindle@tresys.co
 *	   Jason Tang	  <jtang@tresys.com>
 *	   Caleb Case	  <ccase@tresys.com>
 *
 * Copyright (C) 2004-2005,2009 Tresys Technology, LLC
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

/* This file implements only the publicly-visible module functions to libsemanage. */

#include "direct_api.h"
#include "modules.h"
#include "semanage_conf.h"
#include "semanage_store.h"

#include <stdarg.h>
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <errno.h>
#include <ctype.h>
#include <unistd.h>

#include "handle.h"
#include "sha256.h"
#include "debug.h"

int semanage_module_install(semanage_handle_t *sh, char *module_data,
			    size_t data_len, const char *name,
			    const char *ext_lang)
{
	if (sh->funcs->install == NULL) {
		ERR(sh,
		    "No install function defined for this connection type.");
		return -1;
	} else if (!sh->is_connected) {
		ERR(sh, "Not connected.");
		return -1;
	} else if (!sh->is_in_transaction) {
		if (semanage_begin_transaction(sh) < 0) {
			return -1;
		}
	}
	sh->modules_modified = 1;
	return sh->funcs->install(sh, module_data, data_len, name, ext_lang);
}

int semanage_module_install_file(semanage_handle_t *sh, const char *module_name)
{
	if (sh->funcs->install_file == NULL) {
		ERR(sh,
		    "No install function defined for this connection type.");
		return -1;
	} else if (!sh->is_connected) {
		ERR(sh, "Not connected.");
		return -1;
	} else if (!sh->is_in_transaction) {
		if (semanage_begin_transaction(sh) < 0) {
			return -1;
		}
	}
	sh->modules_modified = 1;
	return sh->funcs->install_file(sh, module_name);
}

int semanage_module_extract(semanage_handle_t *sh,
			    semanage_module_key_t *modkey, int extract_cil,
			    void **mapped_data, size_t *data_len,
			    semanage_module_info_t **modinfo)
{
	if (sh->funcs->extract == NULL) {
		ERR(sh, "No get function defined for this connection type.");
		return -1;
	} else if (!sh->is_connected) {
		ERR(sh, "Not connected.");
		return -1;
	}
	return sh->funcs->extract(sh, modkey, extract_cil, mapped_data,
				  data_len, modinfo);
}

/* Legacy function that remains to preserve ABI
 * compatibility. Please use semanage_module_install_file instead.
 */
int semanage_module_upgrade_file(semanage_handle_t *sh, const char *module_name)
{
	return semanage_module_install_file(sh, module_name);
}

int semanage_module_remove(semanage_handle_t *sh, char *module_name)
{
	if (sh->funcs->remove == NULL) {
		ERR(sh, "No remove function defined for this connection type.");
		return -1;
	} else if (!sh->is_connected) {
		ERR(sh, "Not connected.");
		return -1;
	} else if (!sh->is_in_transaction) {
		if (semanage_begin_transaction(sh) < 0) {
			return -1;
		}
	}
	sh->modules_modified = 1;
	return sh->funcs->remove(sh, module_name);
}

int semanage_module_list(semanage_handle_t *sh,
			 semanage_module_info_t **modinfo, int *num_modules)
{
	if (sh->funcs->list == NULL) {
		ERR(sh, "No list function defined for this connection type.");
		return -1;
	} else if (!sh->is_connected) {
		ERR(sh, "Not connected.");
		return -1;
	}
	return sh->funcs->list(sh, modinfo, num_modules);
}

void semanage_module_info_datum_destroy(semanage_module_info_t *modinfo)
{
	if (modinfo != NULL) {
		modinfo->priority = 0;

		free(modinfo->name);
		modinfo->name = NULL;

		free(modinfo->lang_ext);
		modinfo->lang_ext = NULL;

		modinfo->enabled = -1;
	}
}

semanage_module_info_t *semanage_module_list_nth(semanage_module_info_t *list,
						 int n)
{
	return list + n;
}

const char *semanage_module_get_name(semanage_module_info_t *modinfo)
{
	return modinfo->name;
}

/* Legacy function that remains to preserve ABI
 * compatibility.
 */
extern const char *semanage_module_get_version(semanage_module_info_t *);
const char *semanage_module_get_version(semanage_module_info_t *modinfo
					__attribute__((unused)))
{
	return "";
}

int semanage_module_info_create(semanage_handle_t *sh,
				semanage_module_info_t **modinfo)
{
	assert(sh);
	assert(modinfo);

	*modinfo = malloc(sizeof(semanage_module_info_t));
	if (*modinfo == NULL)
		return -1;

	return semanage_module_info_init(sh, *modinfo);
}

int semanage_module_info_destroy(semanage_handle_t *sh,
				 semanage_module_info_t *modinfo)
{
	assert(sh);

	if (!modinfo) {
		return 0;
	}

	free(modinfo->name);
	free(modinfo->lang_ext);

	return semanage_module_info_init(sh, modinfo);
}

int semanage_module_info_init(semanage_handle_t *sh,
			      semanage_module_info_t *modinfo)
{
	assert(sh);
	assert(modinfo);

	modinfo->priority = 0;
	modinfo->name = NULL;
	modinfo->lang_ext = NULL;
	modinfo->enabled = -1;

	return 0;
}

int semanage_module_info_clone(semanage_handle_t *sh,
			       const semanage_module_info_t *source,
			       semanage_module_info_t *target)
{
	assert(sh);
	assert(source);
	assert(target);

	int status = 0;
	int ret = 0;

	ret = semanage_module_info_destroy(sh, target);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_info_set_priority(sh, target, source->priority);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_info_set_name(sh, target, source->name);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_info_set_lang_ext(sh, target, source->lang_ext);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

	ret = semanage_module_info_set_enabled(sh, target, source->enabled);
	if (ret != 0) {
		status = -1;
		goto cleanup;
	}

cleanup:
	if (status != 0)
		semanage_module_info_destroy(sh, target);
	return status;
}

int semanage_module_info_get_priority(semanage_handle_t *sh,
				      semanage_module_info_t *modinfo,
				      uint16_t *priority)
{
	assert(sh);
	assert(modinfo);
	assert(priority);

	*priority = modinfo->priority;

	return 0;
}

int semanage_module_info_get_name(semanage_handle_t *sh,
				  semanage_module_info_t *modinfo,
				  const char **name)
{
	assert(sh);
	assert(modinfo);
	assert(name);

	*name = modinfo->name;

	return 0;
}

int semanage_module_info_get_lang_ext(semanage_handle_t *sh,
				      semanage_module_info_t *modinfo,
				      const char **lang_ext)
{
	assert(sh);
	assert(modinfo);
	assert(lang_ext);

	*lang_ext = modinfo->lang_ext;

	return 0;
}

int semanage_module_info_get_enabled(semanage_handle_t *sh,
				     semanage_module_info_t *modinfo,
				     int *enabled)
{
	assert(sh);
	assert(modinfo);
	assert(enabled);

	*enabled = modinfo->enabled;

	return 0;
}

int semanage_module_info_set_priority(semanage_handle_t *sh,
				      semanage_module_info_t *modinfo,
				      uint16_t priority)
{
	assert(sh);
	assert(modinfo);

	/* Verify priority */
	if (semanage_module_validate_priority(priority) < 0) {
		errno = 0;
		ERR(sh, "Priority %d is invalid.", priority);
		return -1;
	}

	modinfo->priority = priority;

	return 0;
}

int semanage_module_info_set_name(semanage_handle_t *sh,
				  semanage_module_info_t *modinfo,
				  const char *name)
{
	assert(sh);
	assert(modinfo);
	assert(name);

	char *tmp;

	/* Verify name */
	if (semanage_module_validate_name(name) < 0) {
		errno = 0;
		ERR(sh, "Name %s is invalid.", name);
		return -1;
	}

	tmp = strdup(name);
	if (!tmp) {
		ERR(sh, "No memory available for strdup");
		return -1;
	}

	free(modinfo->name);
	modinfo->name = tmp;

	return 0;
}

int semanage_module_info_set_lang_ext(semanage_handle_t *sh,
				      semanage_module_info_t *modinfo,
				      const char *lang_ext)
{
	assert(sh);
	assert(modinfo);
	assert(lang_ext);

	char *tmp;

	/* Verify extension */
	if (semanage_module_validate_lang_ext(lang_ext) < 0) {
		errno = 0;
		ERR(sh, "Language extensions %s is invalid.", lang_ext);
		return -1;
	}

	tmp = strdup(lang_ext);
	if (!tmp) {
		ERR(sh, "No memory available for strdup");
		return -1;
	}

	free(modinfo->lang_ext);
	modinfo->lang_ext = tmp;

	return 0;
}

int semanage_module_info_set_enabled(semanage_handle_t *sh,
				     semanage_module_info_t *modinfo,
				     int enabled)
{
	assert(sh);
	assert(modinfo);

	/* Verify enabled */
	if (semanage_module_validate_enabled(enabled) < 0) {
		errno = 0;
		ERR(sh, "Enabled status %d is invalid.", enabled);
		return -1;
	}

	modinfo->enabled = enabled;

	return 0;
}

static int semanage_module_build_path(semanage_handle_t *sh,
				      const char *modules_path,
				      const semanage_module_info_t *modinfo,
				      enum semanage_module_path_type type,
				      char *path, size_t len)
{
	assert(sh);
	assert(modinfo);
	assert(path);

	int status = 0;
	int ret = 0;

	const char *file = NULL;

	switch (type) {
	case SEMANAGE_MODULE_PATH_PRIORITY:
		/* verify priority */
		ret = semanage_module_validate_priority(modinfo->priority);
		if (ret < 0) {
			errno = 0;
			ERR(sh, "Priority %d is invalid.", modinfo->priority);
			status = ret;
			goto cleanup;
		}

		ret = snprintf(path, len, "%s/%03u", modules_path,
			       modinfo->priority);
		if (ret < 0 || (size_t)ret >= len) {
			ERR(sh, "Unable to compose priority path.");
			status = -1;
			goto cleanup;
		}
		break;
	case SEMANAGE_MODULE_PATH_NAME:
		/* verify priority and name */
		ret = semanage_module_validate_priority(modinfo->priority);
		if (ret < 0) {
			errno = 0;
			ERR(sh, "Priority %d is invalid.", modinfo->priority);
			status = -1;
			goto cleanup;
		}

		ret = semanage_module_validate_name(modinfo->name);
		if (ret < 0) {
			errno = 0;
			ERR(sh, "Name %s is invalid.", modinfo->name);
			status = -1;
			goto cleanup;
		}

		ret = snprintf(path, len, "%s/%03u/%s", modules_path,
			       modinfo->priority, modinfo->name);
		if (ret < 0 || (size_t)ret >= len) {
			ERR(sh, "Unable to compose name path.");
			status = -1;
			goto cleanup;
		}
		break;
	case SEMANAGE_MODULE_PATH_HLL:
		if (file == NULL)
			file = "hll";
		/* FALLTHRU */
	case SEMANAGE_MODULE_PATH_CIL:
		if (file == NULL)
			file = "cil";
		/* FALLTHRU */
	case SEMANAGE_MODULE_PATH_LANG_EXT:
		if (file == NULL)
			file = "lang_ext";

		/* verify priority and name */
		ret = semanage_module_validate_priority(modinfo->priority);
		if (ret < 0) {
			errno = 0;
			ERR(sh, "Priority %d is invalid.", modinfo->priority);
			status = -1;
			goto cleanup;
		}

		ret = semanage_module_validate_name(modinfo->name);
		if (ret < 0) {
			errno = 0;
			ERR(sh, "Name %s is invalid.", modinfo->name);
			status = -1;
			goto cleanup;
		}

		ret = snprintf(path, len, "%s/%03u/%s/%s", modules_path,
			       modinfo->priority, modinfo->name, file);
		if (ret < 0 || (size_t)ret >= len) {
			ERR(sh, "Unable to compose path for %s file.", file);
			status = -1;
			goto cleanup;
		}
		break;
	case SEMANAGE_MODULE_PATH_DISABLED:
		/* verify name */
		ret = semanage_module_validate_name(modinfo->name);
		if (ret < 0) {
			errno = 0;
			ERR(sh, "Name %s is invalid.", modinfo->name);
			status = -1;
			goto cleanup;
		}

		ret = snprintf(path, len, "%s/disabled/%s", modules_path,
			       modinfo->name);
		if (ret < 0 || (size_t)ret >= len) {
			ERR(sh, "Unable to compose disabled status path.");
			status = -1;
			goto cleanup;
		}
		break;
	default:
		ERR(sh, "Invalid module path type %d.", type);
		status = -1;
		goto cleanup;
	}

cleanup:
	return status;
}

static const char *semanage_module_write_root(semanage_handle_t *sh)
{
	return sh->is_in_transaction ?
		       semanage_path(SEMANAGE_TMP, SEMANAGE_MODULES) :
		       semanage_path(SEMANAGE_ACTIVE, SEMANAGE_MODULES);
}

int semanage_module_get_path(semanage_handle_t *sh,
			     const semanage_module_info_t *modinfo,
			     enum semanage_module_path_type type, char *path,
			     size_t len)
{
	return semanage_module_build_path(sh, semanage_module_write_root(sh),
					  modinfo, type, path, len);
}

/*
 * Read-side variant: search the writable modules root (TMP when in
 * a transaction, ACTIVE otherwise) and then each ro-store-root's ACTIVE
 * modules root, filling @path with the first location that exists.
 * When the module exists nowhere, @path is left with the writable root
 * value so the caller's error message names the write target.
 * A missing CIL cache beside an HLL source must be rebuilt, not replaced
 * by a lower root's cache for a different source module.
 */
int semanage_module_find_path(semanage_handle_t *sh,
			      const semanage_module_info_t *modinfo,
			      enum semanage_module_path_type type, char *path,
			      size_t len)
{
	unsigned int i, n = semanage_ro_root_count();
	const char *root;
	char hll_path[PATH_MAX], lang_ext_path[PATH_MAX];
	int cil_module, ret;

	/*
	 * The root that holds a CIL module has lang_ext beside it. A root
	 * without that, writable or read-only, holds at most the cache
	 * compiled from the HLL module of another root, which is stale once
	 * that module has become a CIL one.
	 */
	cil_module = n > 0 && type == SEMANAGE_MODULE_PATH_CIL &&
		     !strcasecmp(modinfo->lang_ext, "cil");

	for (i = 0;; i++) {
		root = (i == 0) ?
			       semanage_module_write_root(sh) :
			       semanage_ro_active_path(i - 1, SEMANAGE_MODULES);
		ret = semanage_module_build_path(sh, root, modinfo, type, path,
						 len);
		if (ret != 0)
			return ret;
		if (cil_module) {
			ret = semanage_module_build_path(
				sh, root, modinfo,
				SEMANAGE_MODULE_PATH_LANG_EXT, lang_ext_path,
				sizeof(lang_ext_path));
			if (ret != 0 || access(lang_ext_path, F_OK) == 0)
				return ret;
		} else if (access(path, F_OK) == 0) {
			return 0;
		}

		if (type == SEMANAGE_MODULE_PATH_CIL) {
			ret = semanage_module_build_path(
				sh, root, modinfo, SEMANAGE_MODULE_PATH_HLL,
				hll_path, sizeof(hll_path));
			if (ret != 0 || access(hll_path, F_OK) == 0)
				return ret;
		}
		if (i == n)
			break;
	}

	/* Not found anywhere; restore the writable-root path */
	return semanage_module_build_path(sh, semanage_module_write_root(sh),
					  modinfo, type, path, len);
}

int semanage_module_in_ro_root(semanage_handle_t *sh, unsigned int idx,
			       const semanage_module_info_t *modinfo)
{
	static const enum semanage_module_path_type files[] = {
		SEMANAGE_MODULE_PATH_LANG_EXT,
		SEMANAGE_MODULE_PATH_HLL,
	};
	const char *root = semanage_ro_active_path(idx, SEMANAGE_MODULES);
	char path[PATH_MAX];
	struct stat st;
	size_t i;

	if (semanage_module_build_path(sh, root, modinfo,
				       SEMANAGE_MODULE_PATH_NAME, path,
				       sizeof(path)) != 0)
		return -1;
	if (lstat(path, &st) < 0) {
		if (errno == ENOENT)
			return 0;
		goto err;
	}
	/* A link that leads nowhere is not the same as no module. */
	if (stat(path, &st) < 0)
		goto err;

	for (i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
		if (semanage_module_build_path(sh, root, modinfo, files[i],
					       path, sizeof(path)) != 0)
			return -1;
		if (lstat(path, &st) == 0)
			return 1;
		if (errno != ENOENT)
			goto err;
	}
	return 0;

err:
	ERR(sh, "Unable to access module %s at priority %u in %s.",
	    modinfo->name, modinfo->priority, root);
	return -1;
}

/*
 * Unlike semanage_module_find_path(), tell a disabled file that does not exist
 * from one that might: a module must not be enabled because the file that
 * disables it cannot be accessed. @path is the file that was found, or the
 * last one that could not be checked.
 */
int semanage_module_find_disabled(semanage_handle_t *sh,
				  const semanage_module_info_t *modinfo,
				  int ro_only, char *path, size_t len)
{
	unsigned int i, n = semanage_ro_root_count();
	const char *root;
	char fn[PATH_MAX];
	struct stat sb;
	int status = 0;

	for (i = ro_only ? 1 : 0; i <= n; i++) {
		root = (i == 0) ?
			       semanage_module_write_root(sh) :
			       semanage_ro_active_path(i - 1, SEMANAGE_MODULES);
		if (semanage_module_build_path(sh, root, modinfo,
					       SEMANAGE_MODULE_PATH_DISABLED,
					       fn, sizeof(fn)) != 0)
			return -1;
		if (stat(fn, &sb) == 0) {
			snprintf(path, len, "%s", fn);
			return 1;
		}
		if (errno != ENOENT) {
			ERR(sh, "Unable to access %s.", fn);
			snprintf(path, len, "%s", fn);
			status = -1;
		}
	}

	return status;
}

int semanage_module_key_create(semanage_handle_t *sh,
			       semanage_module_key_t **modkey)
{
	assert(sh);
	assert(modkey);

	*modkey = malloc(sizeof(semanage_module_key_t));
	if (*modkey == NULL)
		return -1;

	return semanage_module_key_init(sh, *modkey);
}

int semanage_module_key_destroy(semanage_handle_t *sh,
				semanage_module_key_t *modkey)
{
	assert(sh);

	if (!modkey) {
		return 0;
	}

	free(modkey->name);

	return semanage_module_key_init(sh, modkey);
}

int semanage_module_key_init(semanage_handle_t *sh,
			     semanage_module_key_t *modkey)
{
	assert(sh);
	assert(modkey);

	modkey->name = NULL;
	modkey->priority = 0;

	return 0;
}

int semanage_module_key_get_name(semanage_handle_t *sh,
				 semanage_module_key_t *modkey,
				 const char **name)
{
	assert(sh);
	assert(modkey);
	assert(name);

	*name = modkey->name;

	return 0;
}

int semanage_module_key_get_priority(semanage_handle_t *sh,
				     semanage_module_key_t *modkey,
				     uint16_t *priority)
{
	assert(sh);
	assert(modkey);
	assert(priority);

	*priority = modkey->priority;

	return 0;
}

int semanage_module_key_set_name(semanage_handle_t *sh,
				 semanage_module_key_t *modkey,
				 const char *name)
{
	assert(sh);
	assert(modkey);
	assert(name);

	int status = 0;
	char *tmp = NULL;

	if (semanage_module_validate_name(name) < 0) {
		errno = 0;
		ERR(sh, "Name %s is invalid.", name);
		return -1;
	}

	tmp = strdup(name);
	if (tmp == NULL) {
		ERR(sh, "No memory available for strdup");
		status = -1;
		goto cleanup;
	}

	free(modkey->name);
	modkey->name = tmp;

cleanup:
	return status;
}

int semanage_module_key_set_priority(semanage_handle_t *sh,
				     semanage_module_key_t *modkey,
				     uint16_t priority)
{
	assert(sh);
	assert(modkey);

	if (semanage_module_validate_priority(priority) < 0) {
		errno = 0;
		ERR(sh, "Priority %d is invalid.", priority);
		return -1;
	}

	modkey->priority = priority;

	return 0;
}

int semanage_module_get_enabled(semanage_handle_t *sh,
				const semanage_module_key_t *modkey,
				int *enabled)
{
	assert(sh);
	assert(modkey);
	assert(enabled);

	if (sh->funcs->get_enabled == NULL) {
		ERR(sh,
		    "No get_enabled function defined for this connection type.");
		return -1;
	} else if (!sh->is_connected) {
		ERR(sh, "Not connected.");
		return -1;
	}

	return sh->funcs->get_enabled(sh, modkey, enabled);
}

int semanage_module_set_enabled(semanage_handle_t *sh,
				const semanage_module_key_t *modkey,
				int enabled)
{
	assert(sh);
	assert(modkey);

	if (sh->funcs->set_enabled == NULL) {
		ERR(sh,
		    "No set_enabled function defined for this connection type.");
		return -1;
	} else if (!sh->is_connected) {
		ERR(sh, "Not connected.");
		return -1;
	} else if (!sh->is_in_transaction) {
		if (semanage_begin_transaction(sh) < 0) {
			return -1;
		}
	}

	sh->modules_modified = 1;
	return sh->funcs->set_enabled(sh, modkey, enabled);
}

/* Converts a string to a priority
 *
 * returns -1 if str is not a valid priority.
 * returns 0 and sets priority if str is a valid priority
 */
int semanage_string_to_priority(const char *str, uint16_t *priority)
{
	unsigned long val;
	char *endptr = NULL;
	int status = -1;

	if (str == NULL || priority == NULL) {
		goto exit;
	}

	errno = 0;

	val = strtoul(str, &endptr, 10);

	if (errno != 0 || endptr == str || *endptr != '\0' ||
	    val > UINT16_MAX) {
		goto exit;
	}

	if (semanage_module_validate_priority((uint16_t)val) < 0) {
		goto exit;
	}

	*priority = val;
	status = 0;

exit:
	return status;
}

/* Validates a module info struct.
 *
 * Returns -1 if module is invalid, 0 otherwise.
 */
int semanage_module_info_validate(const semanage_module_info_t *modinfo)
{
	if (semanage_module_validate_priority(modinfo->priority) != 0 ||
	    semanage_module_validate_name(modinfo->name) != 0 ||
	    semanage_module_validate_lang_ext(modinfo->lang_ext) != 0 ||
	    semanage_module_validate_enabled(modinfo->enabled) != 0) {
		return -1;
	}
	return 0;
}

#define PRIORITY_MIN 1
#define PRIORITY_MAX 999

/* Validates priority.
 *
 * returns -1 if priority is not in the valid range, returns 0 otherwise
 */
int semanage_module_validate_priority(uint16_t priority)
{
	if (priority >= PRIORITY_MIN && priority <= PRIORITY_MAX) {
		return 0;
	}

	return -1;
}

/* Validates module name.
 *
 * A module name must match one of the following regular expressions
 * to be considered valid:
 *
 * ^[a-zA-Z](\.?[a-zA-Z0-9_-])*$
 *
 * returns -1 if name is not valid, returns 0 otherwise
 */
int semanage_module_validate_name(const char *name)
{
	int status = 0;

	if (name == NULL) {
		status = -1;
		goto exit;
	}

	if (!isalpha((unsigned char)*name)) {
		status = -1;
		goto exit;
	}

#define ISVALIDCHAR(c) (isalnum((unsigned char)c) || c == '_' || c == '-')

	for (name++; *name; name++) {
		if (ISVALIDCHAR(*name)) {
			continue;
		}
		if (*name == '.' && name++ && ISVALIDCHAR(*name)) {
			continue;
		}
		status = -1;
		goto exit;
	}

#undef ISVALIDCHAR

exit:
	return status;
}

/* Validates module enabled status.
 *
 * Valid enabled values are 1, 0, and -1.
 *
 * returns 0 if enabled is a valid value, returns -1 otherwise.
 */
int semanage_module_validate_enabled(int enabled)
{
	if (enabled == 1 || enabled == 0 || enabled == -1) {
		return 0;
	}

	return -1;
}

/* Validate extension.
 *
 * An extension must match the following regular expression to be
 * considered valid:
 *
 * ^[a-zA-Z0-9][a-zA-Z0-9_-]*$
 *
 * returns 0 if ext is a valid value, returns -1 otherwise.
 */
int semanage_module_validate_lang_ext(const char *ext)
{
	int status = 0;

	if (ext == NULL) {
		status = -1;
		goto exit;
	}

	if (!isalnum((unsigned char)*ext)) {
		status = -1;
		goto exit;
	}

#define ISVALIDCHAR(c) (isalnum((unsigned char)c) || c == '_' || c == '-')

	for (ext++; *ext; ext++) {
		if (ISVALIDCHAR(*ext)) {
			continue;
		}
		status = -1;
		goto exit;
	}

#undef ISVALIDCHAR

exit:
	return status;
}

int semanage_module_get_module_info(semanage_handle_t *sh,
				    const semanage_module_key_t *modkey,
				    semanage_module_info_t **modinfo)
{
	assert(sh);
	assert(modkey);
	assert(modinfo);

	if (sh->funcs->get_module_info == NULL) {
		ERR(sh,
		    "No get module info function defined for this connection type.");
		return -1;
	} else if (!sh->is_connected) {
		ERR(sh, "Not connected.");
		return -1;
	}

	return sh->funcs->get_module_info(sh, modkey, modinfo);
}

int semanage_module_list_all(semanage_handle_t *sh,
			     semanage_module_info_t **modinfos,
			     int *modinfos_len)
{
	assert(sh);
	assert(modinfos);
	assert(modinfos_len);

	if (sh->funcs->list_all == NULL) {
		ERR(sh,
		    "No list all function defined for this connection type.");
		return -1;
	} else if (!sh->is_connected) {
		ERR(sh, "Not connected.");
		return -1;
	}

	return sh->funcs->list_all(sh, modinfos, modinfos_len);
}

int semanage_module_install_info(semanage_handle_t *sh,
				 const semanage_module_info_t *modinfo,
				 char *data, size_t data_len)
{
	if (sh->funcs->install_info == NULL) {
		ERR(sh,
		    "No install info function defined for this connection type.");
		return -1;
	} else if (!sh->is_connected) {
		ERR(sh, "Not connected.");
		return -1;
	} else if (!sh->is_in_transaction) {
		if (semanage_begin_transaction(sh) < 0) {
			return -1;
		}
	}
	sh->modules_modified = 1;
	return sh->funcs->install_info(sh, modinfo, data, data_len);
}

int semanage_module_remove_key(semanage_handle_t *sh,
			       const semanage_module_key_t *modkey)
{
	if (sh->funcs->remove_key == NULL) {
		ERR(sh,
		    "No remove key function defined for this connection type.");
		return -1;
	} else if (!sh->is_connected) {
		ERR(sh, "Not connected.");
		return -1;
	} else if (!sh->is_in_transaction) {
		if (semanage_begin_transaction(sh) < 0) {
			return -1;
		}
	}
	sh->modules_modified = 1;
	return sh->funcs->remove_key(sh, modkey);
}

static const char CHECKSUM_TYPE[] = "sha256";
const size_t CHECKSUM_CONTENT_SIZE =
	sizeof(CHECKSUM_TYPE) + 1 + 2 * SHA256_HASH_SIZE;

void semanage_hash_to_checksum_string(const uint8_t *hash, char *checksum)
{
	size_t i;

	checksum += sprintf(checksum, "%s:", CHECKSUM_TYPE);
	for (i = 0; i < SHA256_HASH_SIZE; i++) {
		checksum += sprintf(checksum, "%02x", (unsigned)hash[i]);
	}
}

int semanage_module_compute_checksum(semanage_handle_t *sh,
				     semanage_module_key_t *modkey, int cil,
				     char **checksum, size_t *checksum_len)
{
	semanage_module_info_t *extract_info = NULL;
	SHA256_HASH sha256_hash;
	char *checksum_str;
	void *data;
	size_t data_len = 0;
	int result;

	if (!checksum_len)
		return -1;

	if (!checksum) {
		*checksum_len = CHECKSUM_CONTENT_SIZE;
		return 0;
	}

	result = semanage_module_extract(sh, modkey, cil, &data, &data_len,
					 &extract_info);
	if (result != 0)
		return -1;

	semanage_module_info_destroy(sh, extract_info);
	free(extract_info);

	Sha256Calculate(data, data_len, &sha256_hash);

	munmap(data, data_len);

	checksum_str = malloc(CHECKSUM_CONTENT_SIZE + 1 /* '\0' */);
	if (!checksum_str)
		return -1;

	semanage_hash_to_checksum_string(sha256_hash.bytes, checksum_str);

	*checksum = checksum_str;
	*checksum_len = CHECKSUM_CONTENT_SIZE;
	return 0;
}
