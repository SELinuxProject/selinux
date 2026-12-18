#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>

#include <selinux/selinux.h>
#include <selinux/context.h>

#include "selinux_internal.h"
#include "callbacks.h"

/* Process line from seusers.conf and split into its fields.
   Returns 0 on success, -1 on comments, -2 on a malformed line, and -3
   if memory runs out. */
static int process_seusers(const char *buffer, char **luserp, char **seuserp,
			   char **levelp, int mls_enabled)
{
	char *newbuf = strdup(buffer);
	char *luser = NULL, *seuser = NULL, *level = NULL;
	char *start, *end;
	int mls_found = 1;
	int rc = -2;

	if (!newbuf)
		return -3;

	start = newbuf;
	while (isspace((unsigned char)*start))
		start++;
	if (*start == '#' || *start == 0) {
		free(newbuf);
		return -1; /* Comment or empty line, skip over */
	}
	end = strchr(start, ':');
	if (!end)
		goto err;
	*end = 0;

	luser = strdup(start);
	if (!luser) {
		rc = -3;
		goto err;
	}

	start = end + 1;
	end = strchr(start, ':');
	if (!end) {
		mls_found = 0;

		end = start;
		while (*end && !isspace((unsigned char)*end))
			end++;
	}
	*end = 0;

	seuser = strdup(start);
	if (!seuser) {
		rc = -3;
		goto err;
	}

	if (!strcmp(seuser, ""))
		goto err;

	/* Skip MLS if disabled, or missing. */
	if (!mls_enabled || !mls_found)
		goto out;

	start = ++end;
	while (*end && !isspace((unsigned char)*end))
		end++;
	*end = 0;

	level = strdup(start);
	if (!level) {
		rc = -3;
		goto err;
	}

	if (!strcmp(level, ""))
		goto err;

out:
	free(newbuf);
	*luserp = luser;
	*seuserp = seuser;
	*levelp = level;
	return 0;
err:
	free(newbuf);
	free(luser);
	free(seuser);
	free(level);
	return rc;
}

int require_seusers = 0;

#include <pwd.h>
#include <grp.h>

/* Stores the primary group of name in *gid, or (gid_t)-1 if there is no
   such user. Returns -1 with errno set if the user cannot be looked up. */
static int get_default_gid(const char *name, gid_t *gid)
{
	struct passwd pwstorage, *pwent = NULL;
	int rc;
	/* Allocate space for the getpwnam_r buffer */
	char *rbuf = NULL;
	long rbuflen = sysconf(_SC_GETPW_R_SIZE_MAX);
	if (rbuflen <= 0)
		rbuflen = 1024;

	*gid = (gid_t)-1;
	for (;;) {
		rbuf = malloc(rbuflen);
		if (rbuf == NULL)
			return -1;

		rc = getpwnam_r(name, &pwstorage, rbuf, rbuflen, &pwent);
		if (rc == ERANGE &&
		    !__builtin_smull_overflow(rbuflen, 2, &rbuflen)) {
			free(rbuf);
			continue;
		}
		if (rc == 0 && pwent)
			*gid = pwent->pw_gid;

		break;
	}

	free(rbuf);
	if (rc != 0) {
		errno = rc;
		return -1;
	}
	return 0;
}

/* Returns 1 if name is a member of group, 0 if it is not or there is no
   such group, and -1 with errno set if membership cannot be determined. */
static int check_group(const char *group, const char *name, const gid_t gid)
{
	int match = 0, listed = 0;
	int saved_errno;
	const int entry_errno = errno;
	int i, ng = 0;
	gid_t *groups = NULL;
	struct group gbuf, *grent = NULL;

	long rbuflen = sysconf(_SC_GETGR_R_SIZE_MAX);
	if (rbuflen <= 0)
		rbuflen = 1024;
	char *rbuf;

	while (1) {
		rbuf = malloc(rbuflen);
		if (rbuf == NULL)
			return -1;
		int retval = getgrnam_r(group, &gbuf, rbuf, rbuflen, &grent);
		if (retval == ERANGE && rbuflen < LONG_MAX / 2) {
			free(rbuf);
			rbuflen = rbuflen * 2;
		} else if (retval != 0) {
			errno = retval;
			goto err;
		} else if (grent == NULL) {
			goto done;
		} else {
			break;
		}
	}

	/* getgrouplist() always includes the primary group. */
	if (gid == grent->gr_gid) {
		match = 1;
		goto done;
	}
	for (i = 0; !listed && grent->gr_mem && grent->gr_mem[i]; i++)
		listed = !strcmp(grent->gr_mem[i], name);

	errno = 0;
	if (getgrouplist(name, gid, NULL, &ng) < 0) {
		if (ng == 0)
			goto err;
		groups = calloc(ng, sizeof(*groups));
		if (!groups)
			goto err;
		errno = 0;
		if (getgrouplist(name, gid, groups, &ng) < 0)
			goto err;
	} else {
		/* WTF?  ng was 0 and we didn't fail? Are we in 0 groups? */
		ng = 0;
	}

	for (i = 0; i < ng; i++) {
		if (grent->gr_gid == groups[i]) {
			match = 1;
			goto done;
		}
	}

	/*
	 * getgrouplist() does not report every error of the group database
	 * backends, and leaves out the groups of the failed ones. It is the
	 * other way round for a user who is only in its result: not all
	 * backends list the members of a group.
	 */
	if (listed) {
		selinux_log(
			SELINUX_ERROR,
			"%s is listed as a member of group %s, but the group is missing from the groups of the user\n",
			name, group);
		errno = EIO;
		goto err;
	}

done:
	free(groups);
	free(rbuf);
	errno = entry_errno;
	return match;
err:
	/* getgrouplist() need not set errno, e.g. when the list has grown. */
	saved_errno = errno ? errno : EAGAIN;
	free(groups);
	free(rbuf);
	errno = saved_errno;
	return -1;
}

int getseuserbyname(const char *name, char **r_seuser, char **r_level)
{
	FILE *cfg = NULL;
	size_t size = 0;
	char *buffer = NULL;
	int rc;
	int giderr = 0;
	int grouperr = 0;
	int readerr = 0;
	unsigned long lineno = 0;
	int mls_enabled = is_selinux_mls_enabled();

	char *username = NULL;
	char *seuser = NULL;
	char *level = NULL;
	char *groupseuser = NULL;
	char *grouplevel = NULL;
	char *defaultseuser = NULL;
	char *defaultlevel = NULL;

	gid_t gid;

	if (get_default_gid(name, &gid) < 0)
		giderr = errno;

	cfg = selinux_policy_fopen(selinux_usersconf_path(), "re");
	if (!cfg) {
		/* Only a missing file means that there are no mappings. */
		if (errno != ENOENT)
			return -1;
		goto nomatch;
	}

	__fsetlocking(cfg, FSETLOCKING_BYCALLER);
	while (getline(&buffer, &size, cfg) > 0) {
		/* If a read fails in the middle of a line, getline() returns
		   the part before the error: do not take it for an entry. */
		if (ferror(cfg))
			break;

		++lineno;
		rc = process_seusers(buffer, &username, &seuser, &level,
				     mls_enabled);
		if (rc == -1)
			continue; /* comment, skip */
		if (rc == -2) {
			selinux_log(SELINUX_ERROR,
				    "%s:  error on line %lu, skipping...\n",
				    selinux_usersconf_path(), lineno);
			continue;
		}

		if (rc == -3) {
			readerr = ENOMEM;
			break;
		}

		/* Only an entry for a user is matched by name: a group entry
		   is selected by membership, the default as the last resort. */
		if (username[0] != '%' && strcmp(username, "__default__") &&
		    !strcmp(username, name))
			break;

		/* Once a group lookup has failed, membership of the groups
		   listed after it can no longer select the mapping. Without
		   the primary group no membership can be ruled out at all. */
		rc = 0;
		if (username[0] == '%' && !groupseuser && !grouperr) {
			if (giderr)
				grouperr = giderr;
			else
				rc = check_group(&username[1], name, gid);
		}
		if (rc > 0) {
			groupseuser = seuser;
			grouplevel = level;
		} else {
			if (rc < 0)
				grouperr = errno;
			if (!defaultseuser &&
			    !strcmp(username, "__default__")) {
				defaultseuser = seuser;
				defaultlevel = level;
			} else {
				free(seuser);
				free(level);
			}
		}
		free(username);
		username = NULL;
		seuser = NULL;
	}

	/* getline() also returns -1 on an error. An entry for the user, which
	   overrides the others, may be in the part that was not read. */
	if (!seuser && !readerr && (ferror(cfg) || !feof(cfg)))
		readerr = errno ? errno : EIO;
	if (readerr) {
		free(buffer);
		fclose(cfg);
		free(defaultseuser);
		free(defaultlevel);
		free(groupseuser);
		free(grouplevel);
		errno = readerr;
		return -1;
	}

	free(buffer);
	fclose(cfg);

	if (seuser) {
		free(username);
		free(defaultseuser);
		free(defaultlevel);
		free(groupseuser);
		free(grouplevel);
		*r_seuser = seuser;
		*r_level = level;
		return 0;
	}

	/* Only an entry for the user itself overrides a group mapping, so
	   do not fall back to the default when group membership is unknown. */
	if (grouperr) {
		free(defaultseuser);
		free(defaultlevel);
		errno = grouperr;
		return -1;
	}

	if (groupseuser) {
		free(defaultseuser);
		free(defaultlevel);
		*r_seuser = groupseuser;
		*r_level = grouplevel;
		return 0;
	}

	if (defaultseuser) {
		*r_seuser = defaultseuser;
		*r_level = defaultlevel;
		return 0;
	}

nomatch:
	if (require_seusers)
		return -1;

	/* Fall back to the Linux username and no level. */
	seuser = strdup(name);
	if (!seuser)
		return -1;
	*r_seuser = seuser;
	*r_level = NULL;
	return 0;
}

int getseuser(const char *username, const char *service, char **r_seuser,
	      char **r_level)
{
	int ret = -1;
	int saved_errno;
	int found = 0;
	int len = 0;
	char *seuser = NULL;
	char *level = NULL;
	char *buffer = NULL;
	size_t size = 0;
	char *rec = NULL;
	char *path = NULL;
	FILE *fp = NULL;

	/*
	 * Prevent path traversal via crafted username; no valid username
	 * should be NULL, start with ".", or contain a '/'.
	 */
	if (!username || !username[0] || username[0] == '.' ||
	    strchr(username, '/'))
		goto seusers;

	if (asprintf(&path, "%s/logins/%s", selinux_policy_root(), username) <
	    0) {
		errno = ENOMEM;
		return -1;
	}
	fp = selinux_policy_fopen(path, "re");
	saved_errno = errno;
	free(path);
	if (fp == NULL) {
		/* Only a missing file means that there is no entry in it. */
		if (saved_errno == ENOENT)
			goto seusers;
		errno = saved_errno;
		return -1;
	}
	__fsetlocking(fp, FSETLOCKING_BYCALLER);
	while (!found && getline(&buffer, &size, fp) > 0) {
		/* The line may be cut short, see getseuserbyname(). */
		if (ferror(fp))
			break;
		if (strncmp(buffer, "*:", 2) != 0) {
			if (!service)
				continue;
			len = strlen(service);
			if (strncmp(buffer, service, len) != 0 ||
			    buffer[len] != ':')
				continue;
			found = 1;
		}
		free(rec);
		rec = strdup(buffer);
		if (!rec)
			goto out;
	}

	/* The entry for the service may be in the part that was not read. */
	if (!found && (ferror(fp) || !feof(fp))) {
		if (!errno)
			errno = EIO;
		goto out;
	}

	if (!rec)
		goto seusers;
	seuser = strchr(rec, ':');
	if (!seuser)
		goto seusers;

	seuser++;
	len = strlen(seuser);
	if (len && seuser[len - 1] == '\n')
		seuser[len - 1] = 0;

	/* The range is optional: service:seuser[:range]. */
	level = strchr(seuser, ':');
	if (level) {
		*level = 0;
		level++;
	}
	if (!*seuser)
		goto seusers;
	seuser = strdup(seuser);
	if (!seuser)
		goto out;

	if (level) {
		level = strdup(level);
		if (!level) {
			free(seuser);
			goto out;
		}
	}
	*r_seuser = seuser;
	*r_level = level;
	ret = 0;

out:
	saved_errno = errno;
	free(buffer);
	fclose(fp);
	free(rec);
	errno = saved_errno;
	return ret;

seusers:
	free(buffer);
	if (fp)
		fclose(fp);
	free(rec);
	return getseuserbyname(username, r_seuser, r_level);
}
