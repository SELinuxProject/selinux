#include <stdio.h>
#include <stdio_ext.h>
#include <string.h>
#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <limits.h>
#include <unistd.h>
#include <pthread.h>
#include <errno.h>
#include <fcntl.h>
#include "policy.h"
#include "selinux_internal.h"
#include "get_default_type_internal.h"

#define SELINUXDEFAULT "targeted"
#define SELINUXTYPETAG "SELINUXTYPE="
#define SELINUXTAG "SELINUX="
#define REQUIRESEUSERS "REQUIRESEUSERS="

/* Indices for file paths arrays. */
#define BINPOLICY 0
#define CONTEXTS_DIR 1
#define FILE_CONTEXTS 2
#define HOMEDIR_CONTEXTS 3
#define DEFAULT_CONTEXTS 4
#define USER_CONTEXTS 5
#define FAILSAFE_CONTEXT 6
#define DEFAULT_TYPE 7
/* BOOLEANS is deprecated */
#define BOOLEANS 8
#define MEDIA_CONTEXTS 9
#define REMOVABLE_CONTEXT 10
#define CUSTOMIZABLE_TYPES 11
/* USERS_DIR is deprecated */
#define USERS_DIR 12
#define SEUSERS 13
#define TRANSLATIONS 14
#define NETFILTER_CONTEXTS 15
#define FILE_CONTEXTS_HOMEDIR 16
#define FILE_CONTEXTS_LOCAL 17
#define SECURETTY_TYPES 18
#define X_CONTEXTS 19
#define COLORS 20
#define VIRTUAL_DOMAIN 21
#define VIRTUAL_IMAGE 22
#define FILE_CONTEXT_SUBS 23
#define SEPGSQL_CONTEXTS 24
#define FILE_CONTEXT_SUBS_DIST 25
#define LXC_CONTEXTS 26
#define BOOLEAN_SUBS 27
#define OPENSSH_CONTEXTS 28
#define SYSTEMD_CONTEXTS 29
#define SNAPPERD_CONTEXTS 30
#define OPENRC_CONTEXTS 31
#define NEL 32

/* Part of one-time lazy init */
static pthread_once_t once = PTHREAD_ONCE_INIT;
static void init_selinux_config(void);

/* Ordered configuration-root search list; see selinux_internal.h */
const char *const selinux_confdirs[] = { SELINUXDIR, SELINUXFALLBACKDIRS,
					 NULL };
#define NCONFDIRS (sizeof(selinux_confdirs) / sizeof(selinux_confdirs[0]) - 1)

/* New layout is relative to SELINUXDIR/policytype. */
static char *file_paths[NEL];
#define L1(l) L2(l)
#define L2(l) str##l
static const union file_path_suffixes_data {
	struct {
#define S_(n, s) char L1(__LINE__)[sizeof(s)];
#include "file_path_suffixes.h"
#undef S_
	};
	char str[0];
} file_path_suffixes_data = { {
#define S_(n, s) s,
#include "file_path_suffixes.h"
#undef S_
} };
static const uint16_t file_path_suffixes_idx[NEL] = {
#define S_(n, s) [n] = offsetof(union file_path_suffixes_data, L1(__LINE__)),
#include "file_path_suffixes.h"
#undef S_
};

#undef L1
#undef L2

/*
 * Open the SELinux configuration file, trying each confdir in turn.
 * ENOENT and EACCES fall through: an unreadable copy in a
 * higher-priority root must not mask a readable one in a
 * lower-priority root. Any other error is reported against the
 * location that produced it.
 */
static FILE *open_selinux_config(void)
{
	char path[PATH_MAX];
	FILE *fp;
	unsigned int i;

	for (i = 0; selinux_confdirs[i]; i++) {
		snprintf(path, sizeof(path), "%sconfig", selinux_confdirs[i]);
		fp = fopen(path, "re");
		if (fp || (errno != ENOENT && errno != EACCES))
			return fp;
	}
	errno = ENOENT;
	return NULL;
}

int selinux_getenforcemode(int *enforce)
{
	FILE *cfg = open_selinux_config();
	char *buf = NULL;
	size_t buf_len = 0;
	int ret = -1, mode;
	const size_t len = sizeof(SELINUXTAG) - 1;

	if (!cfg)
		return -1;

	__fsetlocking(cfg, FSETLOCKING_BYCALLER);

	/*
	 * The first line that begins with the tag as it is written here
	 * decides.  Only a file without such a line is read as for
	 * SELINUXTYPE=, where white space before the tag and any case are
	 * accepted: its first line of that kind decides then.
	 */
	while (getline(&buf, &buf_len, cfg) > 0) {
		const bool exact = !strncmp(buf, SELINUXTAG, len);
		const char *tag = buf;

		if (!exact) {
			if (ret == 0)
				continue;
			while (isspace((unsigned char)*tag))
				tag++;
			if (strncasecmp(tag, SELINUXTAG, len))
				continue;
		}

		tag += len;
		while (isspace((unsigned char)*tag))
			tag++;

		if (!strncasecmp(tag, "enforcing", sizeof("enforcing") - 1))
			mode = 1;
		else if (!strncasecmp(tag, "permissive",
				      sizeof("permissive") - 1))
			mode = 0;
		else if (!strncasecmp(tag, "disabled", sizeof("disabled") - 1))
			mode = -1;
		else
			continue;

		*enforce = mode;
		ret = 0;
		if (exact)
			break;
	}

	fclose(cfg);
	free(buf);

	return ret;
}

static char *selinux_policytype;

int selinux_getpolicytype(char **type)
{
	__selinux_once(once, init_selinux_config);
	if (!selinux_policytype)
		return -1;
	*type = strdup(selinux_policytype);
	return *type ? 0 : -1;
}

static int setpolicytype(const char *type)
{
	free(selinux_policytype);
	selinux_policytype = strdup(type);
	return selinux_policytype ? 0 : -1;
}

static char *selinux_policyroot = NULL;

/*
 * <confdir><policytype> for each entry in selinux_confdirs[], plus a
 * trailing NULL. [0] is aliased by selinux_policyroot. When
 * selinux_set_policy_root() has been called the search is disabled and
 * only [0] is populated (with the caller-supplied root).
 */
static char *selinux_policyroots[NCONFDIRS + 1];

static void init_selinux_config(void)
{
	int i, *intptr;
	size_t line_len;
	ssize_t len;
	char *line_buf = NULL, *buf_p, *value, *type = NULL, *end;
	FILE *fp;

	if (selinux_policyroot)
		return;

	fp = open_selinux_config();
	if (fp) {
		__fsetlocking(fp, FSETLOCKING_BYCALLER);
		while ((len = getline(&line_buf, &line_len, fp)) > 0) {
			if (line_buf[len - 1] == '\n')
				line_buf[len - 1] = 0;
			buf_p = line_buf;
			while (isspace((unsigned char)*buf_p))
				buf_p++;
			if (*buf_p == '#' || *buf_p == 0)
				continue;

			if (!strncasecmp(buf_p, SELINUXTYPETAG,
					 sizeof(SELINUXTYPETAG) - 1)) {
				buf_p += sizeof(SELINUXTYPETAG) - 1;
				while (isspace((unsigned char)*buf_p))
					buf_p++;
				type = strdup(buf_p);
				if (!type) {
					free(line_buf);
					fclose(fp);
					return;
				}
				end = type + strlen(type) - 1;
				while ((end > type) &&
				       (isspace((unsigned char)*end) ||
					iscntrl((unsigned char)*end))) {
					*end = 0;
					end--;
				}
				if (setpolicytype(type) != 0) {
					free(type);
					free(line_buf);
					fclose(fp);
					return;
				}
				free(type);
				continue;
			} else if (!strncmp(buf_p, REQUIRESEUSERS,
					    sizeof(REQUIRESEUSERS) - 1)) {
				value = buf_p + sizeof(REQUIRESEUSERS) - 1;
				while (isspace((unsigned char)*value))
					value++;
				intptr = &require_seusers;
			} else {
				continue;
			}

			if (isdigit((unsigned char)*value))
				*intptr = atoi(value);
			else if (!strncasecmp(value, "true",
					      sizeof("true") - 1))
				*intptr = 1;
			else if (!strncasecmp(value, "false",
					      sizeof("false") - 1))
				*intptr = 0;
		}
		free(line_buf);
		fclose(fp);
	}

	if (!selinux_policytype && setpolicytype(SELINUXDEFAULT) != 0)
		return;

	for (i = 0; selinux_confdirs[i]; i++)
		if (asprintf(&selinux_policyroots[i], "%s%s",
			     selinux_confdirs[i], selinux_policytype) == -1)
			return;
	selinux_policyroot = selinux_policyroots[0];

	for (i = 0; i < NEL; i++)
		if (asprintf(&file_paths[i], "%s%s", selinux_policyroot,
			     file_path_suffixes_data.str +
				     file_path_suffixes_idx[i]) == -1)
			return;
}

static void fini_selinux_policyroot(void) __attribute__((destructor));

static void fini_selinux_policyroot(void)
{
	unsigned int i;

	for (i = 0; i < NCONFDIRS; i++) {
		free(selinux_policyroots[i]);
		selinux_policyroots[i] = NULL;
	}
	selinux_policyroot = NULL;
	for (i = 0; i < NEL; i++) {
		free(file_paths[i]);
		file_paths[i] = NULL;
	}
	free(selinux_policytype);
	selinux_policytype = NULL;
}

void selinux_reset_config(void)
{
	fini_selinux_policyroot();
	init_selinux_config();
}

static const char *get_path(int idx)
{
	__selinux_once(once, init_selinux_config);
	return file_paths[idx];
}

const char *selinux_default_type_path(void)
{
	return get_path(DEFAULT_TYPE);
}

const char *selinux_policy_root(void)
{
	__selinux_once(once, init_selinux_config);
	return selinux_policyroot;
}

int selinux_set_policy_root(const char *path)
{
	int i;
	const char *policy_type = strrchr(path, '/');
	if (!policy_type) {
		errno = EINVAL;
		return -1;
	}
	policy_type++;

	fini_selinux_policyroot();

	selinux_policyroot = selinux_policyroots[0] = strdup(path);
	if (!selinux_policyroot)
		return -1;

	if (setpolicytype(policy_type) != 0)
		return -1;

	for (i = 0; i < NEL; i++)
		if (asprintf(&file_paths[i], "%s%s", selinux_policyroot,
			     file_path_suffixes_data.str +
				     file_path_suffixes_idx[i]) == -1)
			return -1;

	return 0;
}

const char *selinux_path(void)
{
	return SELINUXDIR;
}

const char *selinux_default_context_path(void)
{
	return get_path(DEFAULT_CONTEXTS);
}

const char *selinux_securetty_types_path(void)
{
	return get_path(SECURETTY_TYPES);
}

const char *selinux_failsafe_context_path(void)
{
	return get_path(FAILSAFE_CONTEXT);
}

const char *selinux_removable_context_path(void)
{
	return get_path(REMOVABLE_CONTEXT);
}

const char *selinux_binary_policy_path(void)
{
	return get_path(BINPOLICY);
}

const char *selinux_current_policy_path(void)
{
	int vers;
	unsigned int i;
	static char policy_path[PATH_MAX];

	if (selinuxfs_path()) {
		snprintf(policy_path, sizeof(policy_path), "%s/policy",
			 selinuxfs_path());
		if (access(policy_path, F_OK) == 0) {
			return policy_path;
		}
	}
	__selinux_once(once, init_selinux_config);
	for (vers = security_policyvers(); vers > 0; vers--) {
		for (i = 0; selinux_policyroots[i]; i++) {
			snprintf(policy_path, sizeof(policy_path),
				 "%s/policy/policy.%d", selinux_policyroots[i],
				 vers);
			if (access(policy_path, F_OK) == 0)
				return policy_path;
		}
	}
	return NULL;
}

const char *selinux_file_context_path(void)
{
	return get_path(FILE_CONTEXTS);
}

const char *selinux_homedir_context_path(void)
{
	return get_path(HOMEDIR_CONTEXTS);
}

const char *selinux_media_context_path(void)
{
	return get_path(MEDIA_CONTEXTS);
}

const char *selinux_customizable_types_path(void)
{
	return get_path(CUSTOMIZABLE_TYPES);
}

const char *selinux_contexts_path(void)
{
	return get_path(CONTEXTS_DIR);
}

const char *selinux_user_contexts_path(void)
{
	return get_path(USER_CONTEXTS);
}

/* Deprecated as local policy booleans no longer supported. */
const char *selinux_booleans_path(void)
{
	return get_path(BOOLEANS);
}

/* Deprecated as no longer supported. */
const char *selinux_users_path(void)
{
	return get_path(USERS_DIR);
}

const char *selinux_usersconf_path(void)
{
	return get_path(SEUSERS);
}

const char *selinux_translations_path(void)
{
	return get_path(TRANSLATIONS);
}

const char *selinux_colors_path(void)
{
	return get_path(COLORS);
}

const char *selinux_netfilter_context_path(void)
{
	return get_path(NETFILTER_CONTEXTS);
}

const char *selinux_file_context_homedir_path(void)
{
	return get_path(FILE_CONTEXTS_HOMEDIR);
}

const char *selinux_file_context_local_path(void)
{
	return get_path(FILE_CONTEXTS_LOCAL);
}

const char *selinux_x_context_path(void)
{
	return get_path(X_CONTEXTS);
}

const char *selinux_virtual_domain_context_path(void)
{
	return get_path(VIRTUAL_DOMAIN);
}

const char *selinux_virtual_image_context_path(void)
{
	return get_path(VIRTUAL_IMAGE);
}

const char *selinux_lxc_contexts_path(void)
{
	return get_path(LXC_CONTEXTS);
}

const char *selinux_openrc_contexts_path(void)
{
	return get_path(OPENRC_CONTEXTS);
}

const char *selinux_openssh_contexts_path(void)
{
	return get_path(OPENSSH_CONTEXTS);
}

const char *selinux_snapperd_contexts_path(void)
{
	return get_path(SNAPPERD_CONTEXTS);
}

const char *selinux_systemd_contexts_path(void)
{
	return get_path(SYSTEMD_CONTEXTS);
}

const char *selinux_booleans_subs_path(void)
{
	return get_path(BOOLEAN_SUBS);
}

const char *selinux_file_context_subs_path(void)
{
	return get_path(FILE_CONTEXT_SUBS);
}

const char *selinux_file_context_subs_dist_path(void)
{
	return get_path(FILE_CONTEXT_SUBS_DIST);
}

const char *selinux_sepgsql_context_path(void)
{
	return get_path(SEPGSQL_CONTEXTS);
}

const char *const *selinux_policy_roots(void)
{
	__selinux_once(once, init_selinux_config);
	return (const char *const *)selinux_policyroots;
}

/*
 * If @path is under selinux_policy_root(), rebuild it under @root and
 * write the result to @out. Returns 0 on success, -1 if @path is not
 * under the primary root or the result would truncate.
 */
static int selinux_policy_remap(const char *path, const char *root, char *out,
				size_t outlen)
{
	size_t plen;

	if (!selinux_policyroot)
		return -1;
	plen = strlen(selinux_policyroot);
	if (strncmp(path, selinux_policyroot, plen) != 0)
		return -1;
	if (path[plen] != '/' && path[plen] != '\0')
		return -1;
	if ((size_t)snprintf(out, outlen, "%s%s", root, path + plen) >= outlen)
		return -1;
	return 0;
}

/*
 * ENOENT and EACCES fall through to the next configuration root.
 * EACCES is treated the same as ENOENT so that a file the caller cannot
 * read cannot mask a readable copy in a lower-priority root; any other
 * error is returned against the root that produced it. If nothing was
 * readable, errno is EACCES if any root refused, otherwise ENOENT.
 */
FILE *selinux_policy_fopen(const char *path, const char *mode)
{
	char alt[PATH_MAX];
	unsigned int i;
	int refused = 0;
	FILE *fp;

	fp = fopen(path, mode);
	if (fp || (errno != ENOENT && errno != EACCES))
		return fp;
	refused |= (errno == EACCES);

	__selinux_once(once, init_selinux_config);
	for (i = 1; selinux_policyroots[i]; i++) {
		if (selinux_policy_remap(path, selinux_policyroots[i], alt,
					 sizeof(alt)))
			break;
		fp = fopen(alt, mode);
		if (fp || (errno != ENOENT && errno != EACCES))
			return fp;
		refused |= (errno == EACCES);
	}
	errno = refused ? EACCES : ENOENT;
	return NULL;
}

int selinux_policy_open(const char *path, int flags)
{
	char alt[PATH_MAX];
	unsigned int i;
	int fd, refused = 0;

	fd = open(path, flags);
	if (fd >= 0 || (errno != ENOENT && errno != EACCES))
		return fd;
	refused |= (errno == EACCES);

	__selinux_once(once, init_selinux_config);
	for (i = 1; selinux_policyroots[i]; i++) {
		if (selinux_policy_remap(path, selinux_policyroots[i], alt,
					 sizeof(alt)))
			break;
		fd = open(alt, flags);
		if (fd >= 0 || (errno != ENOENT && errno != EACCES))
			return fd;
		refused |= (errno == EACCES);
	}
	errno = refused ? EACCES : ENOENT;
	return -1;
}

int selinux_policy_readable(const char *path)
{
	int fd;

	if (faccessat(AT_FDCWD, path, R_OK, AT_EACCESS) == 0)
		return 0;
	if (errno != EACCES && errno != EPERM)
		return -1;
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
	if (fd < 0)
		return -1;
	close(fd);
	return 0;
}

int selinux_policy_resolve(const char *path, const char *sibling, char *out,
			   size_t outlen)
{
	char probe[PATH_MAX];
	char refused[PATH_MAX];
	unsigned int i;
	int refused_errno = 0;

	__selinux_once(once, init_selinux_config);

	if (strlcpy(out, path, outlen) >= outlen)
		goto noent;
	for (i = 0;; i++) {
		if (selinux_policy_readable(out) == 0)
			return 0;
		/*
		 * Only a file that is not there, or that the caller is
		 * refused (EACCES, EPERM), falls through to the next root,
		 * which may have one that can be read. Any other error does
		 * not tell that this root has no such file, so neither is a
		 * file of a later root used in its place nor the file
		 * reported as missing.
		 */
		if (errno != ENOENT && errno != EACCES && errno != EPERM)
			return -1;
		if (errno != ENOENT && !refused_errno) {
			refused_errno = errno;
			strlcpy(refused, out, sizeof(refused));
		}
		if (sibling) {
			snprintf(probe, sizeof(probe), "%s%s", out, sibling);
			if (selinux_policy_readable(probe) == 0)
				return 0;
			if (errno != ENOENT && errno != EACCES &&
			    errno != EPERM) {
				/* Name the file that the error is about. */
				strlcpy(out, probe, outlen);
				return -1;
			}
			if (errno != ENOENT && !refused_errno) {
				refused_errno = errno;
				strlcpy(refused, out, sizeof(refused));
			}
		}
		if (!selinux_policyroots[i + 1] ||
		    selinux_policy_remap(path, selinux_policyroots[i + 1], out,
					 outlen))
			break;
	}

	/* Let callers report a read denial even if only a fallback refused. */
	if (refused_errno) {
		strlcpy(out, refused, outlen);
		errno = refused_errno;
		return -1;
	}
	/* Nothing found: leave primary path in @out for diagnostics. */
	strlcpy(out, path, outlen);
noent:
	errno = ENOENT;
	return -1;
}
