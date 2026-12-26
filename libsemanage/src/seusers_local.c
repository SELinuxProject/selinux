/* Copyright (C) 2005 Red Hat, Inc. */

struct semanage_seuser;
struct semanage_seuser_key;
typedef struct semanage_seuser_key record_key_t;
typedef struct semanage_seuser record_t;
#define DBASE_RECORD_DEFINED

#include <sepol/policydb.h>
#include <sepol/context.h>
#include <libaudit.h>
#include <errno.h>
#include <stdbool.h>
#include <unistd.h>
#include "user_internal.h"
#include "seuser_internal.h"
#include "handle.h"
#include "semanage_store.h"
#include "database.h"
#include "debug.h"
#include "string.h"
#include <stdlib.h>

/* Is there a linked policy for the kernel policy in use? A store that has not
 * been rebuilt since libsemanage 2.7 has none. Do not go on to the next store
 * then: its linked policy belongs to another kernel policy. If this cannot be
 * determined, assume that there is one, so that reading it reports the error.
 */
static bool have_linked_policy(semanage_handle_t *handle)
{
	const char *path;
	unsigned int i;

	for (i = 0; (path = semanage_policydb_path(handle->is_in_transaction,
						   SEMANAGE_LINKED, i));
	     i++) {
		if (access(path, F_OK) == 0 || errno != ENOENT)
			return true;
		path = semanage_policydb_path(handle->is_in_transaction,
					      SEMANAGE_STORE_KERNEL, i);
		if (access(path, F_OK) == 0 || errno != ENOENT)
			return false;
	}
	return false;
}

/* Look up a user in the linked policy, which has no local modifications.
 * The record has the default prefix: that is not in the policy.
 * Returns 1 if the user was found, 0 if it does not exist, < 0 on error. */
static int query_linked_user(semanage_handle_t *handle,
			     const semanage_user_key_t *key,
			     semanage_user_t **user)
{
	dbase_config_t *dconfig = semanage_user_base_dbase_linked(handle);
	semanage_user_base_t *base = NULL;
	int exists, rc;

	if (dbase_exists(handle, dconfig, (const record_key_t *)key, &exists) <
	    0)
		return -1;
	if (!exists)
		return 0;

	if (dbase_query(handle, dconfig, (const record_key_t *)key,
			(record_t **)&base) < 0)
		return -1;
	rc = semanage_user_join(handle, base, NULL, user);
	semanage_user_base_free(base);
	return rc < 0 ? -1 : 1;
}

/* Look up the user of a new login mapping. The local record comes first: it
 * overrides the policy, and only there is a user found that was added or
 * modified earlier in the same transaction.
 * Without one, the user may have had a local record that the transaction
 * deleted. The kernel policy still includes it, so use the linked policy if
 * there is one.
 * Returns 1 if the user was found, 0 if it does not exist, < 0 on error. */
static int query_new_user(semanage_handle_t *handle,
			  const semanage_user_key_t *key,
			  semanage_user_t **user)
{
	dbase_config_t *local = semanage_user_dbase_local(handle);
	int exists, rc;

	if (semanage_user_exists_local(handle, key, &exists) < 0)
		return -1;
	if (exists) {
		rc = semanage_user_query_local(handle, key, user);
		return rc < 0 ? -1 : 1;
	}

	if (local->dtable->is_modified(local->dbase) &&
	    have_linked_policy(handle))
		return query_linked_user(handle, key, user);

	if (semanage_user_exists(handle, key, &exists) < 0)
		return -1;
	if (exists) {
		rc = semanage_user_query(handle, key, user);
		return rc < 0 ? -1 : 1;
	}

	return 0;
}

/* The audit record of a login mapping change that is not committed yet */
struct semanage_seuser_audit {
	int type;
	char *msg;
	char *name;
	char *sename;
	char *roles;
	char *mls;
	char *psename;
	char *proles;
	char *pmls;
	struct semanage_seuser_audit *next;
};

static void semanage_seuser_audit_free(struct semanage_seuser_audit *rec)
{
	if (!rec)
		return;

	free(rec->msg);
	free(rec->name);
	free(rec->sename);
	free(rec->roles);
	free(rec->mls);
	free(rec->psename);
	free(rec->proles);
	free(rec->pmls);
	free(rec);
}

/* Drop the audit records of changes that are not going to be committed */
void semanage_seuser_audit_discard(semanage_handle_t *handle)
{
	struct semanage_seuser_audit *rec;

	while ((rec = handle->seuser_audit) != NULL) {
		handle->seuser_audit = rec->next;
		semanage_seuser_audit_free(rec);
	}
}

/* Send the audit records of the login mapping changes that a commit
 * was to install, with the result of that commit. A commit that fails
 * leaves none of the changes of its transaction in the handle, so the
 * records are done with either way. */
void semanage_seuser_audit_commit(semanage_handle_t *handle, int success)
{
	struct semanage_seuser_audit *rec;
	int fd;

	if (!handle->seuser_audit)
		return;

	fd = audit_open();
	if (fd < 0)
		ERR(handle, "could not send login mapping audit records");

	for (rec = handle->seuser_audit; rec && fd >= 0; rec = rec->next)
		audit_log_semanage_message(fd, rec->type, NULL, rec->msg,
					   rec->name, 0, rec->sename,
					   rec->roles, rec->mls, rec->psename,
					   rec->proles, rec->pmls, NULL, NULL,
					   NULL, success);
	audit_close(fd);
	semanage_seuser_audit_discard(handle);
}

static char *semanage_user_roles(semanage_handle_t *handle, const char *sename,
				 bool new_user)
{
	char *roles = NULL;
	unsigned int num_roles;
	size_t i;
	size_t size = 0;
	const char **roles_arr;
	semanage_user_key_t *key = NULL;
	semanage_user_t *user;
	bool found;
	if (semanage_user_key_create(handle, sename, &key) >= 0) {
		if (new_user)
			found = query_new_user(handle, key, &user) > 0;
		else
			found = semanage_user_query(handle, key, &user) >= 0;
		if (found) {
			if (semanage_user_get_roles(handle, user, &roles_arr,
						    &num_roles) >= 0) {
				for (i = 0; i < num_roles; i++) {
					size += (strlen(roles_arr[i]) + 1);
				}
				if (num_roles == 0) {
					roles = strdup("");
				} else {
					roles = malloc(size);
					if (roles) {
						strcpy(roles, roles_arr[0]);
						for (i = 1; i < num_roles;
						     i++) {
							strcat(roles, ",");
							strcat(roles,
							       roles_arr[i]);
						}
					}
				}
				free(roles_arr);
			}
			semanage_user_free(user);
		}
		semanage_user_key_free(key);
	}
	return roles;
}

static int semanage_seuser_audit(semanage_handle_t *handle,
				 const semanage_seuser_t *seuser,
				 const semanage_seuser_t *previous,
				 int audit_type, int success)
{
	const char *name = NULL;
	const char *sename = NULL;
	char *roles = NULL;
	const char *mls = NULL;
	const char *psename = NULL;
	const char *pmls = NULL;
	char *proles = NULL;
	char msg[1024];
	const char *sep = "-";
	struct semanage_seuser_audit *rec, **tail;
	int rc = -1;
	strcpy(msg, "login");
	if (previous) {
		name = semanage_seuser_get_name(previous);
		psename = semanage_seuser_get_sename(previous);
		pmls = semanage_seuser_get_mlsrange(previous);
		proles = semanage_user_roles(handle, psename, false);
	}
	if (seuser) {
		name = semanage_seuser_get_name(seuser);
		sename = semanage_seuser_get_sename(seuser);
		mls = semanage_seuser_get_mlsrange(seuser);
		roles = semanage_user_roles(handle, sename, true);
	}
	if (audit_type != AUDIT_ROLE_REMOVE) {
		if (sename && (!psename || strcmp(psename, sename) != 0)) {
			strcat(msg, sep);
			strcat(msg, "sename");
			sep = ",";
		}
		if (roles && (!proles || strcmp(proles, roles) != 0)) {
			strcat(msg, sep);
			strcat(msg, "role");
			sep = ",";
		}
		if (mls && (!pmls || strcmp(pmls, mls) != 0)) {
			strcat(msg, sep);
			strcat(msg, "range");
		}
	}

	int fd = audit_open();
	if (fd < 0) {
		/* If kernel doesn't support audit, bail out */
		if (errno == EINVAL || errno == EPROTONOSUPPORT ||
		    errno == EAFNOSUPPORT) {
			rc = 0;
			goto err;
		}
		rc = fd;
		goto err;
	}
	if (success) {
		/* The change is only validated and installed by
		 * semanage_commit(), which sends the record with its
		 * result. */
		rec = calloc(1, sizeof(*rec));
		if (!rec || !(rec->msg = strdup(msg)) ||
		    (name && !(rec->name = strdup(name))) ||
		    (sename && !(rec->sename = strdup(sename))) ||
		    (roles && !(rec->roles = strdup(roles))) ||
		    (mls && !(rec->mls = strdup(mls))) ||
		    (psename && !(rec->psename = strdup(psename))) ||
		    (proles && !(rec->proles = strdup(proles))) ||
		    (pmls && !(rec->pmls = strdup(pmls)))) {
			ERR(handle,
			    "out of memory, could not queue audit record");
			semanage_seuser_audit_free(rec);
			goto err;
		}
		rec->type = audit_type;
		for (tail = &handle->seuser_audit; *tail; tail = &(*tail)->next)
			;
		*tail = rec;
		rc = 0;
		goto err;
	}
	audit_log_semanage_message(fd, audit_type, NULL, msg, name, 0, sename,
				   roles, mls, psename, proles, pmls, NULL,
				   NULL, NULL, success);
	rc = 0;
err:
	audit_close(fd);
	free(roles);
	free(proles);
	return rc;
}

int semanage_seuser_modify_local(semanage_handle_t *handle,
				 const semanage_seuser_key_t *key,
				 const semanage_seuser_t *data)
{
	int rc;
	__attribute__((format(printf, 3, 4))) void (
		*callback)(void *, semanage_handle_t *, const char *, ...) =
		handle->msg_callback;
	dbase_config_t *dconfig = semanage_seuser_dbase_local(handle);
	const char *sename = semanage_seuser_get_sename(data);
	const char *mls_range = semanage_seuser_get_mlsrange(data);
	semanage_seuser_t *previous = NULL;
	semanage_seuser_t *new = NULL;

	if (!sename) {
		errno = EINVAL;
		return -1;
	}
	rc = semanage_seuser_clone(handle, data, &new);
	if (rc < 0) {
		goto err;
	}

	if (!mls_range && semanage_mls_enabled(handle)) {
		semanage_user_key_t *ukey = NULL;
		semanage_user_t *u = NULL;
		rc = semanage_user_key_create(handle, sename, &ukey);
		if (rc < 0)
			goto err;

		rc = query_new_user(handle, ukey, &u);
		semanage_user_key_free(ukey);
		if (rc == 0) {
			ERR(handle,
			    "selinux user %s does not exist, could not get "
			    "its MLS range",
			    sename);
			errno = EINVAL;
			rc = -1;
		}
		if (rc < 0)
			goto err;

		mls_range = semanage_user_get_mlsrange(u);
		if (mls_range)
			rc = semanage_seuser_set_mlsrange(handle, new,
							  mls_range);
		semanage_user_free(u);
		if (rc < 0)
			goto err;
	}

	handle->msg_callback = NULL;
	(void)semanage_seuser_query(handle, key, &previous);
	handle->msg_callback = callback;
	rc = dbase_modify(handle, dconfig, key, new);
	if (semanage_seuser_audit(handle, new, previous, AUDIT_ROLE_ASSIGN,
				  rc == 0) < 0)
		rc = -1;
err:
	if (previous)
		semanage_seuser_free(previous);
	semanage_seuser_free(new);
	return rc;
}

int semanage_seuser_del_local(semanage_handle_t *handle,
			      const semanage_seuser_key_t *key)
{
	int rc;
	int exists = 1;
	__attribute__((format(printf, 3, 4))) void (
		*callback)(void *, semanage_handle_t *, const char *, ...) =
		handle->msg_callback;
	semanage_seuser_t *seuser = NULL;
	dbase_config_t *dconfig = semanage_seuser_dbase_local(handle);

	handle->msg_callback = NULL;
	(void)dbase_exists(handle, dconfig, key, &exists);
	handle->msg_callback = callback;
	rc = dbase_del(handle, dconfig, key);
	/* Without a local mapping nothing is removed: a mapping of the
	 * policy stays as it is, and there is nothing to audit. */
	if (rc == 0 && !exists)
		return rc;
	semanage_seuser_query(handle, key, &seuser);
	if (semanage_seuser_audit(handle, NULL, seuser, AUDIT_ROLE_REMOVE,
				  rc == 0) < 0)
		rc = -1;
	if (seuser)
		semanage_seuser_free(seuser);
	return rc;
}

int semanage_seuser_query_local(semanage_handle_t *handle,
				const semanage_seuser_key_t *key,
				semanage_seuser_t **response)
{
	dbase_config_t *dconfig = semanage_seuser_dbase_local(handle);
	return dbase_query(handle, dconfig, key, response);
}

int semanage_seuser_exists_local(semanage_handle_t *handle,
				 const semanage_seuser_key_t *key,
				 int *response)
{
	dbase_config_t *dconfig = semanage_seuser_dbase_local(handle);
	return dbase_exists(handle, dconfig, key, response);
}

int semanage_seuser_count_local(semanage_handle_t *handle,
				unsigned int *response)
{
	dbase_config_t *dconfig = semanage_seuser_dbase_local(handle);
	return dbase_count(handle, dconfig, response);
}

int semanage_seuser_iterate_local(
	semanage_handle_t *handle,
	int (*handler)(const semanage_seuser_t *record, void *varg),
	void *handler_arg)
{
	dbase_config_t *dconfig = semanage_seuser_dbase_local(handle);
	return dbase_iterate(handle, dconfig, handler, handler_arg);
}

int semanage_seuser_list_local(semanage_handle_t *handle,
			       semanage_seuser_t ***records,
			       unsigned int *count)
{
	dbase_config_t *dconfig = semanage_seuser_dbase_local(handle);
	return dbase_list(handle, dconfig, records, count);
}

struct validate_handler_arg {
	semanage_handle_t *handle;
	const sepol_policydb_t *policydb;
};

static int validate_handler(const semanage_seuser_t *seuser, void *varg)
{
	semanage_user_t *user = NULL;
	semanage_user_key_t *key = NULL;
	int exists, mls_ok;

	/* Unpack varg */
	struct validate_handler_arg *arg = (struct validate_handler_arg *)varg;
	semanage_handle_t *handle = arg->handle;
	const sepol_policydb_t *policydb = arg->policydb;

	/* Unpack seuser */
	const char *name = semanage_seuser_get_name(seuser);
	const char *sename = semanage_seuser_get_sename(seuser);
	const char *mls_range = semanage_seuser_get_mlsrange(seuser);
	const char *user_mls_range;

	/* Make sure the (SElinux) user exists */
	if (semanage_user_key_create(handle, sename, &key) < 0)
		goto err;
	if (semanage_user_exists(handle, key, &exists) < 0)
		goto err;
	if (!exists) {
		ERR(handle, "selinux user %s does not exist", sename);
		goto invalid;
	}

	/* Verify that the mls range is valid, and that it's contained
	 * within the (SELinux) user mls range. This range is optional */
	if (mls_range && sepol_policydb_mls_enabled(policydb)) {
		if (semanage_user_query(handle, key, &user) < 0)
			goto err;
		user_mls_range = semanage_user_get_mlsrange(user);

		if (sepol_mls_check(handle->sepolh, policydb, mls_range) < 0)
			goto invalid;
		if (sepol_mls_contains(handle->sepolh, policydb, user_mls_range,
				       mls_range, &mls_ok) < 0)
			goto err;

		if (!mls_ok) {
			ERR(handle,
			    "MLS range %s for Unix user %s "
			    "exceeds allowed range %s for SELinux user %s",
			    mls_range, name, user_mls_range, sename);
			goto invalid;
		}

	} else if (mls_range) {
		ERR(handle,
		    "MLS is disabled, but MLS range %s "
		    "was found for Unix user %s",
		    mls_range, name);
		goto invalid;
	}

	semanage_user_key_free(key);
	semanage_user_free(user);
	return 0;

err:
	ERR(handle, "could not check if seuser mapping for %s is valid", name);
	semanage_user_key_free(key);
	semanage_user_free(user);
	return -1;

invalid:
	if (mls_range)
		ERR(handle, "seuser mapping [%s -> (%s, %s)] is invalid", name,
		    sename, mls_range);
	else
		ERR(handle, "seuser mapping [%s -> %s] is invalid", name,
		    sename);
	semanage_user_key_free(key);
	semanage_user_free(user);
	return -1;
}

/* This function may not be called outside a transaction, or
 * it will (1) deadlock, because iterate is not reentrant outside
 * a transaction, and (2) be racy, because it makes multiple dbase calls */

int semanage_seuser_validate_local(semanage_handle_t *handle,
				   const sepol_policydb_t *policydb)
{
	struct validate_handler_arg arg;
	arg.handle = handle;
	arg.policydb = policydb;
	return semanage_seuser_iterate_local(handle, validate_handler, &arg);
}
