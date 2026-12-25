#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#include <selinux/avc.h>
#include <selinux/selinux.h>

#define SCON "user_u:user_r:user_t:s0"
#define TCON "system_u:object_r:sshd_unit_file_t:s0"
#define MAX_FDS 32

int __wrap_is_selinux_enabled(void);
int __wrap_security_getenforce(void);
int __wrap_selinux_status_open(int fallback);
void __wrap_selinux_status_close(void);
int __wrap_selinux_status_updated(void);
int __wrap_getprevcon_raw(char **con);
int __wrap_security_compute_av_flags_raw(const char *scon, const char *tcon,
					 security_class_t tclass,
					 access_vector_t requested,
					 struct av_decision *avd);

static char root[] = "/tmp/class-lookup-failure-XXXXXX";
static int held[MAX_FDS];
static unsigned nheld, decisions;

int __wrap_is_selinux_enabled(void)
{
	return 1;
}

int __wrap_security_getenforce(void)
{
	return 1;
}

int __wrap_selinux_status_open(int fallback)
{
	(void)fallback;
	return 0;
}

void __wrap_selinux_status_close(void)
{
}

int __wrap_selinux_status_updated(void)
{
	return 0;
}

int __wrap_getprevcon_raw(char **con)
{
	*con = strdup(SCON);
	return *con ? 0 : -1;
}

/* The policy defines the classes below but allows nothing. */
int __wrap_security_compute_av_flags_raw(const char *scon, const char *tcon,
					 security_class_t tclass,
					 access_vector_t requested,
					 struct av_decision *avd)
{
	(void)scon;
	(void)tcon;
	(void)tclass;
	(void)requested;
	memset(avd, 0, sizeof(*avd));
	avd->decided = ~0U;
	avd->auditdeny = ~0U;
	decisions++;
	return 0;
}

static int quiet(int type, const char *fmt, ...)
{
	(void)type;
	(void)fmt;
	return 0;
}

static void put(const char *name, const char *text)
{
	char path[128], *slash;
	FILE *fp;

	snprintf(path, sizeof(path), "%s/%s", root, name);
	for (slash = path + strlen(root); (slash = strchr(slash + 1, '/'));) {
		*slash = '\0';
		assert(mkdir(path, 0700) == 0 || errno == EEXIST);
		*slash = '/';
	}
	fp = fopen(path, "w");
	assert(fp && fputs(text, fp) >= 0 && fclose(fp) == 0);
}

static void put_class(const char *name, const char *index)
{
	char path[128];

	snprintf(path, sizeof(path), "class/%s/index", name);
	put(path, index);
	snprintf(path, sizeof(path), "class/%s/perms/start", name);
	put(path, "1");
}

static int rm(const char *path, const struct stat *sb, int flag,
	      struct FTW *ftw)
{
	(void)sb;
	(void)flag;
	(void)ftw;
	return remove(path);
}

/* Use up the descriptors of the process, except for "spare" of them. */
static void exhaust_descriptors(unsigned spare)
{
	struct rlimit lim;
	int fd;

	assert(getrlimit(RLIMIT_NOFILE, &lim) == 0);
	if (lim.rlim_cur > MAX_FDS)
		lim.rlim_cur = MAX_FDS;
	assert(setrlimit(RLIMIT_NOFILE, &lim) == 0);

	while ((fd = open("/dev/null", O_RDONLY | O_CLOEXEC)) >= 0) {
		assert(nheld < MAX_FDS);
		held[nheld++] = fd;
	}
	assert(errno == EMFILE && nheld >= spare);
	while (spare--)
		close(held[--nheld]);
}

static void release_descriptors(void)
{
	while (nheld)
		close(held[--nheld]);
}

int main(void)
{
	const struct security_class_mapping map[] = {
		{ "service", { "start", NULL } },
		{ "nosuchclass", { "start", NULL } },
		{ NULL, { NULL } }
	};

	/* selinuxfs of an enforcing system with handle_unknown=allow */
	assert(mkdtemp(root));
	put("deny_unknown", "0");
	put("reject_unknown", "0");
	put_class("service", "2");
	/* not the selinuxfs of the host, if it has one */
	fini_selinuxmnt();
	set_selinuxmnt(root);
	selinux_set_callback(SELINUX_CB_LOG,
			     (union selinux_callback){ .func_log = quiet });

	/* Controls: the policy is asked, an unknown class is allowed. */
	errno = 0;
	assert(selinux_check_access(SCON, TCON, "service", "start", NULL) ==
	       -1);
	assert(errno == EACCES && decisions == 1);
	assert(selinux_check_access(SCON, TCON, "nosuchclass", "start", NULL) ==
	       0);
	assert(string_to_security_class("nosuchclass") == 0);
	assert(errno == EINVAL);
	assert(string_to_security_class("no/such/class") == 0);
	assert(errno == EINVAL);
	assert(selinux_check_passwd_access(1) == 0);
	put_class("passwd", "3");

	/*
	 * A policy load empties the class cache. With one descriptor left
	 * the next lookup reads the class index but not its permissions.
	 * That is a failure, not a class that the policy does not define.
	 */
	selinux_flush_class_cache();
	exhaust_descriptors(1);
	errno = 0;
	assert(selinux_check_access(SCON, TCON, "service", "start", NULL) ==
	       -1);
	assert(errno == EMFILE);
	errno = 0;
	assert(string_to_security_class("service") == 0);
	assert(errno == EMFILE);
	assert(selinux_check_passwd_access(1) == -1);
	assert(selinux_set_mapping(map) == -1);

	/* Nothing was cached for the failed lookups. */
	release_descriptors();
	errno = 0;
	assert(selinux_check_access(SCON, TCON, "service", "start", NULL) ==
	       -1);
	assert(errno == EACCES);
	assert(selinux_set_mapping(map) == 0);
	/* A lookup that succeeds leaves errno alone. */
	selinux_flush_class_cache();
	errno = ERANGE;
	assert(string_to_security_class("service") == 1);
	assert(errno == ERANGE);
	assert(string_to_security_class("nosuchclass") == 0);

	assert(nftw(root, rm, 8, FTW_DEPTH | FTW_PHYS) == 0);
	puts("class lookup failure: 4 descriptor-exhaustion cases and unknown-class controls passed");
	return 0;
}
