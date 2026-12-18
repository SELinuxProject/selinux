#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#include <selinux/selinux.h>

/*
 * getseuserbyname() must not treat a failed user or group lookup as "not
 * a member": only an entry for the user itself may still decide the mapping.
 * Nor may it treat a seusers file that cannot be read as missing or complete,
 * or getseuser() a logins/<user> file.
 * The passwd and group databases are replaced by the fakes below, so the
 * test depends on no host account and changes no host configuration.
 */

int __wrap_is_selinux_mls_enabled(void);
int __wrap_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result);
int __wrap_getgrnam_r(const char *name, struct group *grp, char *buf,
		      size_t buflen, struct group **result);
int __wrap_getgrouplist(const char *user, gid_t group, gid_t *groups,
			int *ngroups);
void *__wrap_malloc(size_t size);
void *__real_malloc(size_t size);
void *__wrap_calloc(size_t nmemb, size_t size);
void *__real_calloc(size_t nmemb, size_t size);
/* getline(3) is an inline wrapper of __getdelim() in optimized glibc builds. */
ssize_t __real___getdelim(char **line, size_t *n, int delim, FILE *fp);
ssize_t __wrap___getdelim(char **line, size_t *n, int delim, FILE *fp);
ssize_t __wrap_getline(char **line, size_t *n, FILE *fp);
char *__wrap_strdup(const char *str);
char *__real_strdup(const char *str);
FILE *__wrap_fopen(const char *path, const char *mode);
FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen64(const char *path, const char *mode);
FILE *__real_fopen64(const char *path, const char *mode);

#define GID_STAFF 100
#define GID_CONFINED 200
#define GID_OTHER 300

enum fault {
	FAULT_NONE,
	FAULT_PWNAM, /* getpwnam_r() fails with EIO */
	FAULT_PWNAM_RETRY, /* ... asks once for a larger buffer */
	FAULT_PWNAM_RETRY_OOM, /* ... and that buffer cannot be allocated */
	FAULT_GRNAM, /* getgrnam_r(fault_group) fails with EMFILE */
	FAULT_GRNAM_RETRY, /* ... asks once for a larger buffer */
	FAULT_GRNAM_RETRY_OOM, /* ... and that buffer cannot be allocated */
	FAULT_LIST_NO_COUNT, /* getgrouplist() fails without a count */
	FAULT_LIST_OOM, /* the group list cannot be allocated */
	FAULT_LIST_GROWN, /* the group list grew between the two calls */
	FAULT_LIST_PARTIAL, /* the group list lacks a group, without an error */
	FAULT_SEUSERS_OPEN, /* no descriptor is left to open seusers */
	FAULT_SEUSERS_PERM, /* seusers must not be read */
	FAULT_SEUSERS_READ, /* reading seusers fails after the default */
	FAULT_SEUSERS_CUT, /* reading seusers fails after the text cut */
	FAULT_SEUSERS_OOM, /* the entry of carol cannot be copied */
	FAULT_SEUSERS_REQUIRED, /* REQUIRESEUSERS=1, without seusers */
	FAULT_LOGIN_OPEN, /* no descriptor is left to open the login file */
	FAULT_LOGIN_PERM, /* the login file must not be read */
	FAULT_LOGIN_CUT, /* reading the login file fails after the text cut */
	FAULT_COPY_OOM, /* the string oom_text cannot be copied */
};

static enum fault fault;
static const char *fault_group;
static unsigned int grnam_calls, fault_hits, cases;
static int fail_malloc, fail_calloc;
static unsigned int logged;
static char seusers[256], login[300];
/* Set by libselinux from REQUIRESEUSERS in the configuration. */
extern int require_seusers;
static const char *cut;
static int oom_at; /* the copy to fail: line, name, SELinux user, level */
static const char *oom_text; /* the copy to fail with FAULT_COPY_OOM */

static int __attribute__((format(printf, 2, 3)))
log_callback(int type, const char *fmt, ...)
{
	char msg[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	if (type == SELINUX_ERROR && strstr(msg, "dave") &&
	    strstr(msg, "group confined"))
		logged++;
	return 0;
}

int __wrap_is_selinux_mls_enabled(void)
{
	return 1;
}

int __wrap_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result)
{
	static size_t first_buflen;

	(void)buf;
	*result = NULL;
	if (fault == FAULT_PWNAM) {
		fault_hits++;
		return EIO;
	}
	if (fault == FAULT_PWNAM_RETRY || fault == FAULT_PWNAM_RETRY_OOM) {
		if (!fault_hits++) {
			first_buflen = buflen;
			fail_malloc = fault == FAULT_PWNAM_RETRY_OOM;
			return ERANGE;
		}
		assert(buflen == 2 * first_buflen);
	}
	/*
	 * %confined is not in the group confined. %staff and __default__ are,
	 * as it is their primary group, and %staff is not in the group staff.
	 */
	memset(pwd, 0, sizeof(*pwd));
	if (!strcmp(name, "alice"))
		pwd->pw_gid = GID_STAFF;
	else if (!strcmp(name, "bob") || !strcmp(name, "%confined"))
		pwd->pw_gid = GID_OTHER;
	else if (!strcmp(name, "%staff") || !strcmp(name, "__default__"))
		pwd->pw_gid = GID_CONFINED;
	else
		return 0;
	*result = pwd;
	return 0;
}

int __wrap_getgrnam_r(const char *name, struct group *grp, char *buf,
		      size_t buflen, struct group **result)
{
	static size_t first_buflen;

	(void)buf;
	grnam_calls++;
	*result = NULL;
	if (fault_group && !strcmp(name, fault_group)) {
		if (fault == FAULT_GRNAM) {
			fault_hits++;
			return EMFILE;
		}
		if (fault == FAULT_GRNAM_RETRY ||
		    fault == FAULT_GRNAM_RETRY_OOM) {
			if (!fault_hits++) {
				first_buflen = buflen;
				fail_malloc = fault == FAULT_GRNAM_RETRY_OOM;
				return ERANGE;
			}
			assert(buflen == 2 * first_buflen);
		}
	}
	static char dave[] = "dave";
	static char *confined_members[] = { dave, NULL };

	memset(grp, 0, sizeof(*grp));
	if (!strcmp(name, "staff")) {
		grp->gr_gid = GID_STAFF;
	} else if (!strcmp(name, "confined")) {
		grp->gr_gid = GID_CONFINED;
		grp->gr_mem = confined_members;
	} else {
		return 0;
	}
	*result = grp;
	return 0;
}

/*
 * alice: primary group staff, also in confined; anyone else: primary only.
 * dave, who has no passwd entry, is also in confined, and is listed as a
 * member of it.
 */
int __wrap_getgrouplist(const char *user, gid_t group, gid_t *groups,
			int *ngroups)
{
	gid_t list[2] = { group, GID_CONFINED };
	int n = strcmp(user, "alice") && strcmp(user, "dave") ? 1 : 2;

	if (fault == FAULT_LIST_NO_COUNT) {
		fault_hits++;
		errno = ENOMEM;
		return -1;
	}
	if (fault == FAULT_LIST_PARTIAL) {
		fault_hits++;
		n = 1;
	}
	if (fault == FAULT_LIST_OOM && !groups)
		fail_calloc = 1;
	if (fault == FAULT_LIST_GROWN && groups) {
		fault_hits++;
		n = *ngroups + 1;
	}
	if (*ngroups < n) {
		*ngroups = n;
		return -1;
	}
	memcpy(groups, list, n * sizeof(*groups));
	*ngroups = n;
	return n;
}

void *__wrap_malloc(size_t size)
{
	if (fail_malloc) {
		fail_malloc = 0;
		fault_hits++;
		errno = ENOMEM;
		return NULL;
	}
	return __real_malloc(size);
}

void *__wrap_calloc(size_t nmemb, size_t size)
{
	if (fail_calloc) {
		fail_calloc = 0;
		fault_hits++;
		errno = ENOMEM;
		return NULL;
	}
	return __real_calloc(nmemb, size);
}

static ssize_t next_line(char **line, size_t *n, int delim, FILE *fp)
{
	static int pending;
	ssize_t rc;

	if (pending) {
		pending = 0;
		fault_hits++;
		errno = EIO;
		return -1;
	}
	rc = __real___getdelim(line, n, delim, fp);
	if (fault == FAULT_SEUSERS_READ && rc > 0 &&
	    !strncmp(*line, "__default__:", 12))
		pending = 1;
	return rc;
}

ssize_t __wrap___getdelim(char **line, size_t *n, int delim, FILE *fp)
{
	return next_line(line, n, delim, fp);
}

ssize_t __wrap_getline(char **line, size_t *n, FILE *fp)
{
	return next_line(line, n, '\n', fp);
}

/* Return the text cut with the first read, and fail the second one. */
static ssize_t cut_read(void *cookie, char *buf, size_t size)
{
	bool *done = cookie;
	size_t len = strlen(cut);

	if (*done) {
		fault_hits++;
		errno = EIO;
		return -1;
	}
	*done = true;
	assert(size >= len);
	memcpy(buf, cut, len);
	return len;
}

static FILE *open_cut(const char *path, const char *mode)
{
	static bool done;

	if (mode[0] != 'r' ||
	    !((fault == FAULT_SEUSERS_CUT && !strcmp(path, seusers)) ||
	      (fault == FAULT_LOGIN_CUT && !strcmp(path, login))))
		return NULL;
	done = false;
	return fopencookie(&done, "r",
			   (cookie_io_functions_t){ .read = cut_read });
}

FILE *__wrap_fopen(const char *path, const char *mode)
{
	FILE *fp = open_cut(path, mode);

	if (fault == FAULT_LOGIN_OPEN && !strcmp(path, login)) {
		fault_hits++;
		errno = EMFILE;
		return NULL;
	}
	return fp ? fp : __real_fopen(path, mode);
}

FILE *__wrap_fopen64(const char *path, const char *mode)
{
	FILE *fp = open_cut(path, mode);

	if (fault == FAULT_LOGIN_OPEN && !strcmp(path, login)) {
		fault_hits++;
		errno = EMFILE;
		return NULL;
	}
	return fp ? fp : __real_fopen64(path, mode);
}

char *__wrap_strdup(const char *str)
{
	static int copies = -1;

	if (fault == FAULT_SEUSERS_OOM) {
		if (!strncmp(str, "carol:", 6))
			copies = 0;
		else if (copies >= 0)
			copies++;
		if (copies == oom_at) {
			copies = -1;
			fault_hits++;
			errno = ENOMEM;
			return NULL;
		}
	}
	if (fault == FAULT_COPY_OOM && !strcmp(str, oom_text)) {
		fault_hits++;
		errno = ENOMEM;
		return NULL;
	}
	return __real_strdup(str);
}

static void put_file(const char *path, const char *text)
{
	FILE *fp = fopen(path, "w");

	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

/*
 * Look up name with the given fault injected for group.  A NULL seuser
 * means the lookup must fail with error and leave the results untouched.
 */
static void run_case(int api, const char *name, enum fault how,
		     const char *group, const char *seuser, const char *level,
		     int error, unsigned int lookups)
{
	char *sentinel = (char *)&cases;
	char *r_seuser = sentinel, *r_level = sentinel;
	struct rlimit limit, none;
	int rc, saved_errno;

	fault = how;
	fault_group = group;
	grnam_calls = fault_hits = 0;
	require_seusers = how == FAULT_SEUSERS_REQUIRED;
	if (require_seusers)
		fault_hits++;
	if (how == FAULT_SEUSERS_OPEN) {
		assert(getrlimit(RLIMIT_NOFILE, &limit) == 0);
		none = limit;
		none.rlim_cur = 0;
		assert(setrlimit(RLIMIT_NOFILE, &none) == 0);
		fault_hits++;
	} else if (how == FAULT_SEUSERS_PERM) {
		assert(chmod(seusers, 0) == 0);
		fault_hits++;
	} else if (how == FAULT_LOGIN_PERM) {
		assert(chmod(login, 0) == 0);
		fault_hits++;
	}
	errno = ERANGE;
	if (api == 0)
		rc = getseuserbyname(name, &r_seuser, &r_level);
	else
		rc = getseuser(name, "login", &r_seuser, &r_level);
	saved_errno = errno;
	if (how == FAULT_SEUSERS_OPEN)
		assert(setrlimit(RLIMIT_NOFILE, &limit) == 0);
	else if (how == FAULT_SEUSERS_PERM)
		assert(chmod(seusers, 0600) == 0);
	else if (how == FAULT_LOGIN_PERM)
		assert(chmod(login, 0600) == 0);
	errno = saved_errno;
	assert(!fail_malloc && !fail_calloc);
	assert(grnam_calls == lookups);
	if (seuser) {
		assert(rc == 0);
		/* A lookup that succeeds does not clear errno. */
		assert(how != FAULT_NONE || errno != 0);
		assert(!strcmp(r_seuser, seuser));
		if (level)
			assert(r_level && !strcmp(r_level, level));
		else
			assert(!r_level);
		free(r_seuser);
		free(r_level);
	} else {
		assert(fault_hits);
		assert(rc == -1);
		assert(errno == error);
		assert(r_seuser == sentinel && r_level == sentinel);
	}
	cases++;
}

/* getseuser() looks into logins/<user> before it looks into seusers. */
static void login_cases(const char *root)
{
	/* The error is in the middle of the entry or before it was found. */
	static const char *const cuts[] = {
		"*:star_u:s0\nlogin:svc_u:s0-s0:c0",
		"*:star_u:s0\nlogin:svc",
		"*:star_u:s0\nlogin",
		"*:star_u:s0\n",
		"*:star_u",
		"sshd:ssh_u:s0\n",
	};
	char dir[256];

	assert(snprintf(dir, sizeof(dir), "%s/logins", root) > 0);
	assert(snprintf(login, sizeof(login), "%s/carol", dir) > 0);
	assert(mkdir(dir, 0700) == 0);
	put_file(seusers, "__default__:default_u:s0\ncarol:carol_u:s0\n");

	/* Without the file or an entry in it, seusers decides. */
	run_case(1, "carol", FAULT_NONE, NULL, "carol_u", "s0", 0, 0);
	put_file(login, "sshd:ssh_u:s0\n");
	run_case(1, "carol", FAULT_NONE, NULL, "carol_u", "s0", 0, 0);

	/* An empty name must not lead to the logins directory itself. */
	run_case(1, "", FAULT_NONE, NULL, "default_u", "s0", 0, 0);

	put_file(login, "*:star_u:s0\n");
	run_case(1, "carol", FAULT_NONE, NULL, "star_u", "s0", 0, 0);
	put_file(login, "login:svc_u\n*:star_u:s0\n");
	run_case(1, "carol", FAULT_NONE, NULL, "svc_u", NULL, 0, 0);
	put_file(login, "*:star_u:s0\nlogin:svc_u:s0-s0:c0.c9\n");
	run_case(1, "carol", FAULT_NONE, NULL, "svc_u", "s0-s0:c0.c9", 0, 0);

	run_case(1, "carol", FAULT_LOGIN_OPEN, NULL, NULL, NULL, EMFILE, 0);
	/* Permissions do not stop root. */
	if (geteuid() != 0)
		run_case(1, "carol", FAULT_LOGIN_PERM, NULL, NULL, NULL, EACCES,
			 0);

	for (size_t i = 0; i < sizeof(cuts) / sizeof(cuts[0]); i++) {
		cut = cuts[i];
		run_case(1, "carol", FAULT_LOGIN_CUT, NULL, NULL, NULL, EIO, 0);
	}
	/* An entry for the service before the error is final. */
	cut = "login:svc_u:s0\n*:st";
	run_case(1, "carol", FAULT_LOGIN_CUT, NULL, "svc_u", "s0", 0, 0);

	static const char *const copies[] = {
		"*:star_u:s0\n",
		"login:svc_u:s0-s0:c0.c9\n",
		"svc_u",
		"s0-s0:c0.c9",
	};
	for (size_t i = 0; i < sizeof(copies) / sizeof(copies[0]); i++) {
		oom_text = copies[i];
		run_case(1, "carol", FAULT_COPY_OOM, NULL, NULL, NULL, ENOMEM,
			 0);
	}

	assert(unlink(login) == 0 && rmdir(dir) == 0 && unlink(seusers) == 0);
}

int main(void)
{
	char root[] = "/tmp/selinux-seuser-group-XXXXXX";
	/* libsemanage sorts seusers by name: groups, default, then users. */
	const char *group_first = "%confined:group_u:s0\n"
				  "__default__:default_u:s0-s0:c0.c1023\n"
				  "carol:carol_u:s0:c1\n";

	assert(mkdtemp(root));
	assert(snprintf(seusers, sizeof(seusers), "%s/seusers", root) > 0);
	assert(selinux_set_policy_root(root) == 0);

	selinux_set_callback(SELINUX_CB_LOG, (union selinux_callback){
						     .func_log = log_callback,
					     });

	for (int api = 0; api < 2; api++) {
		put_file(seusers, group_first);

		/* Working lookups: member, non-member, buffer retry. */
		run_case(api, "alice", FAULT_NONE, NULL, "group_u", "s0", 0, 1);
		run_case(api, "bob", FAULT_NONE, NULL, "default_u",
			 "s0-s0:c0.c1023", 0, 1);
		run_case(api, "alice", FAULT_GRNAM_RETRY, "confined", "group_u",
			 "s0", 0, 2);

		/*
		 * A user whose name is spelled like a group entry is not a
		 * member for that, and one named like the default entry is
		 * still mapped by its group. It makes no difference whether
		 * there is such a user.
		 */
		run_case(api, "%confined", FAULT_NONE, NULL, "default_u",
			 "s0-s0:c0.c1023", 0, 1);
		run_case(api, "__default__", FAULT_NONE, NULL, "group_u", "s0",
			 0, 1);
		run_case(api, "%other", FAULT_NONE, NULL, "default_u",
			 "s0-s0:c0.c1023", 0, 1);
		put_file(seusers, "%other:other_u:s0\n"
				  "%staff:staff_u:s0\n"
				  "%confined:group_u:s0\n"
				  "__default__:default_u:s0\n");
		run_case(api, "%other", FAULT_NONE, NULL, "default_u", "s0", 0,
			 3);
		run_case(api, "%staff", FAULT_NONE, NULL, "group_u", "s0", 0,
			 3);
		put_file(seusers, "%confined:group_u:s0\n");
		run_case(api, "%confined", FAULT_NONE, NULL, "%confined", NULL,
			 0, 1);
		put_file(seusers, group_first);

		/* Membership unknown: fail, whoever is asked about. */
		run_case(api, "alice", FAULT_GRNAM, "confined", NULL, NULL,
			 EMFILE, 1);
		run_case(api, "bob", FAULT_GRNAM, "confined", NULL, NULL,
			 EMFILE, 1);
		run_case(api, "alice", FAULT_GRNAM_RETRY_OOM, "confined", NULL,
			 NULL, ENOMEM, 1);
		run_case(api, "alice", FAULT_LIST_NO_COUNT, NULL, NULL, NULL,
			 ENOMEM, 1);
		run_case(api, "alice", FAULT_LIST_OOM, NULL, NULL, NULL, ENOMEM,
			 1);
		run_case(api, "alice", FAULT_LIST_GROWN, NULL, NULL, NULL,
			 EAGAIN, 1);

		/*
		 * A listed member whose group list lacks the group, or cannot
		 * be read, gets neither mapping: either may be the wrong one.
		 * A member who is only in the group list (alice) is not a
		 * conflict, but if the list lacks the group nothing shows it.
		 */
		run_case(api, "dave", FAULT_NONE, NULL, "group_u", "s0", 0, 1);
		logged = 0;
		run_case(api, "dave", FAULT_LIST_PARTIAL, NULL, NULL, NULL, EIO,
			 1);
		assert(logged == 1);
		run_case(api, "dave", FAULT_LIST_NO_COUNT, NULL, NULL, NULL,
			 ENOMEM, 1);
		run_case(api, "alice", FAULT_LIST_PARTIAL, NULL, "default_u",
			 "s0-s0:c0.c1023", 0, 1);

		/* Primary group unknown: no group can be ruled out. */
		run_case(api, "alice", FAULT_PWNAM_RETRY, NULL, "group_u", "s0",
			 0, 1);
		run_case(api, "alice", FAULT_PWNAM, NULL, NULL, NULL, EIO, 0);
		run_case(api, "bob", FAULT_PWNAM, NULL, NULL, NULL, EIO, 0);
		run_case(api, "bob", FAULT_PWNAM_RETRY_OOM, NULL, NULL, NULL,
			 ENOMEM, 0);

		/* An entry for the user itself needs no group. */
		run_case(api, "carol", FAULT_GRNAM, "confined", "carol_u",
			 "s0:c1", 0, 1);
		run_case(api, "carol", FAULT_PWNAM, NULL, "carol_u", "s0:c1", 0,
			 0);

		put_file(seusers, "%confined:group_u:s0\n"
				  "__default__:default_u:s0\n"
				  "dave:dave_u:s0\n");
		run_case(api, "dave", FAULT_LIST_PARTIAL, NULL, "dave_u", "s0",
			 0, 1);

		/* A group that does not exist is skipped, not an error. */
		put_file(seusers, "%missing:missing_u:s0\n"
				  "%confined:group_u:s0\n"
				  "__default__:default_u:s0\n");
		run_case(api, "alice", FAULT_NONE, NULL, "group_u", "s0", 0, 2);
		run_case(api, "bob", FAULT_NONE, NULL, "default_u", "s0", 0, 2);

		/* The first matching group wins; later ones are not read. */
		put_file(seusers, "%staff:staff_u:s0\n"
				  "%confined:group_u:s0\n"
				  "__default__:default_u:s0\n");
		run_case(api, "alice", FAULT_GRNAM, "confined", "staff_u", "s0",
			 0, 1);
		/* So does a user whose primary group it is. */
		run_case(api, "alice", FAULT_LIST_NO_COUNT, NULL, "staff_u",
			 "s0", 0, 1);
		run_case(api, "bob", FAULT_GRNAM, "confined", NULL, NULL,
			 EMFILE, 2);

		/* A later group must not stand in for the unknown one. */
		put_file(seusers, "%confined:group_u:s0\n"
				  "%staff:staff_u:s0\n"
				  "__default__:default_u:s0\n");
		run_case(api, "alice", FAULT_NONE, NULL, "group_u", "s0", 0, 1);
		run_case(api, "alice", FAULT_GRNAM, "confined", NULL, NULL,
			 EMFILE, 1);

		/* Nor the Linux user name when there is no default. */
		put_file(seusers, "%confined:group_u:s0\n");
		run_case(api, "bob", FAULT_NONE, NULL, "bob", NULL, 0, 1);
		run_case(api, "bob", FAULT_GRNAM, "confined", NULL, NULL,
			 EMFILE, 1);

		/* Without group entries the primary group is not needed. */
		put_file(seusers, "__default__:default_u:s0\n");
		run_case(api, "alice", FAULT_PWNAM, NULL, "default_u", "s0", 0,
			 0);

		/*
		 * If seusers cannot be read, neither the default nor the name
		 * of the Linux user may stand in for an entry that was missed.
		 */
		put_file(seusers, "%confined:group_u:s0\n"
				  "bob:bob_u:s0\n"
				  "__default__:default_u:s0\n"
				  "carol:carol_u:s0\n");
		run_case(api, "carol", FAULT_SEUSERS_OPEN, NULL, NULL, NULL,
			 EMFILE, 0);
		/* Permissions do not stop root. */
		if (geteuid() != 0)
			run_case(api, "carol", FAULT_SEUSERS_PERM, NULL, NULL,
				 NULL, EACCES, 0);
		run_case(api, "carol", FAULT_NONE, NULL, "carol_u", "s0", 0, 1);
		run_case(api, "carol", FAULT_SEUSERS_READ, NULL, NULL, NULL,
			 EIO, 1);
		/* Even if a group matched: an own entry would override it. */
		run_case(api, "alice", FAULT_SEUSERS_READ, NULL, NULL, NULL,
			 EIO, 1);
		/* An entry for the user before the error is final. */
		run_case(api, "bob", FAULT_SEUSERS_READ, NULL, "bob_u", "s0", 0,
			 1);

		/*
		 * If the error is in the middle of a line, getline() returns
		 * the part before it: an entry that might be cut short is not
		 * used, even if it looks complete.
		 */
		static const char *const cuts[] = {
			"__default__:default_u:s0\ncarol:car",
			"__default__:default_u:s0\ncarol:carol_u",
			"__default__:default_u:s0\ncarol:carol_u:s0",
			"__default__:default_u:s0\ncarol:carol_u:s0:c1,c",
		};
		for (size_t i = 0; i < sizeof(cuts) / sizeof(cuts[0]); i++) {
			cut = cuts[i];
			run_case(api, "carol", FAULT_SEUSERS_CUT, NULL, NULL,
				 NULL, EIO, 0);
		}
		/* Nor is the group of such a line looked up. */
		cut = "__default__:default_u:s0\n%confined:group_u:s0";
		run_case(api, "alice", FAULT_SEUSERS_CUT, NULL, NULL, NULL, EIO,
			 0);
		/* A complete line before the error is still final. */
		cut = "carol:carol_u:s0\n__default__:def";
		run_case(api, "carol", FAULT_SEUSERS_CUT, NULL, "carol_u", "s0",
			 0, 0);

		/* Running out of memory does not make the entry malformed. */
		for (oom_at = 0; oom_at < 4; oom_at++)
			run_case(api, "carol", FAULT_SEUSERS_OOM, NULL, NULL,
				 NULL, ENOMEM, 1);

		/* Without seusers the Linux user name is used. */
		assert(unlink(seusers) == 0);
		run_case(api, "alice", FAULT_NONE, NULL, "alice", NULL, 0, 0);
		oom_text = "alice";
		run_case(api, "alice", FAULT_COPY_OOM, NULL, NULL, NULL, ENOMEM,
			 0);
		/* ... unless the configuration requires seusers. */
		run_case(api, "alice", FAULT_SEUSERS_REQUIRED, NULL, NULL, NULL,
			 ENOENT, 0);
	}

	login_cases(root);

	assert(rmdir(root) == 0);
	printf("PASS %u seuser group lookup cases\n", cases);
	return 0;
}
