#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <dirent.h>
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
struct dirent *__wrap_readdir(DIR *dir);
struct dirent *__real_readdir(DIR *dir);
struct dirent64 *__wrap_readdir64(DIR *dir);
struct dirent64 *__real_readdir64(DIR *dir);
int __wrap_openat(int dirfd, const char *path, int flags, ...);
int __real_openat(int dirfd, const char *path, int flags, ...);
int __wrap_openat64(int dirfd, const char *path, int flags, ...);
int __real_openat64(int dirfd, const char *path, int flags, ...);

/* How far a policy load has got when the lookup goes on. */
enum progress {
	EXCHANGED, /* the new classes are in place, the old ones complete */
	START_REMOVED, /* the first name of the old ones is removed */
	CLASS_UNREADABLE, /* not a load: the "class" directory is closed off */
	REMOVED, /* the old ones are removed */
};

static char root[] = "/tmp/class-lookup-failure-XXXXXX";
static int held[MAX_FDS];
static unsigned nheld, decisions, cases;
/* The readdir() call of the library during which a policy is loaded. */
static int load_at = -1;
static int load_again;
static enum progress load_progress = REMOVED;
/* The number of lookups of a class index during which a policy is loaded. */
static int load_at_index;
/* The same for the permissions of a class, after its index was read. */
static int load_at_perms;
/* The number of such lookups for which the permissions are away, in place. */
static int perms_away;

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

/*
 * Load the same policy again the way the kernel does: build the new
 * classes aside, exchange the new "class" directory with the one in place
 * and remove the old one, the names in it first. The lookup can go on at
 * any point of that.
 */
static void load_policy(enum progress progress)
{
	char old[64], new[64], tmp[128];

	snprintf(old, sizeof(old), "%s/class", root);
	if (progress == CLASS_UNREADABLE) {
		assert(chmod(old, 0) == 0);
		return;
	}

	/* Finish a load that was left at an earlier point. */
	snprintf(tmp, sizeof(tmp), "%s/.swapover", root);
	assert(nftw(tmp, rm, 8, FTW_DEPTH | FTW_PHYS) == 0 || errno == ENOENT);

	put(".swapover/class/service/index", "2");
	put(".swapover/class/service/perms/start", "1");
	put(".swapover/class/service/perms/stop", "2");
	put(".swapover/class/service/perms/status", "3");
	put(".swapover/class/service/perms/reload", "4");
	put(".swapover/class/service/perms/enable", "5");
	put(".swapover/class/passwd/index", "3");
	put(".swapover/class/passwd/perms/passwd", "1");
	snprintf(new, sizeof(new), "%s/.swapover/class", root);
	snprintf(tmp, sizeof(tmp), "%s/.swapover/old", root);
	assert(rename(old, tmp) == 0 && rename(new, old) == 0);
	if (progress == EXCHANGED)
		return;

	if (progress == START_REMOVED) {
		snprintf(tmp, sizeof(tmp),
			 "%s/.swapover/old/service/perms/start", root);
		assert(unlink(tmp) == 0);
		return;
	}

	snprintf(tmp, sizeof(tmp), "%s/.swapover", root);
	assert(nftw(tmp, rm, 8, FTW_DEPTH | FTW_PHYS) == 0);
}

static void load_during_readdir(void)
{
	const int saved_errno = errno;

	if (load_at >= 0 && load_at-- == 0) {
		load_policy(load_progress);
		if (load_again)
			load_at = 0;
	}
	/* readdir() only sets errno when it fails */
	errno = saved_errno;
}

struct dirent *__wrap_readdir(DIR *dir)
{
	load_during_readdir();
	return __real_readdir(dir);
}

struct dirent64 *__wrap_readdir64(DIR *dir)
{
	load_during_readdir();
	return __real_readdir64(dir);
}

/*
 * A load when the lookup has reached the "class" directory and is on its
 * way to the index. The library opens nothing with O_CREAT here: there is
 * no mode.
 */
static void load_before_index(const char *path)
{
	size_t len = strlen(path);

	if (load_at_index && len > 6 && !strcmp(path + len - 6, "/index")) {
		load_at_index--;
		load_policy(load_progress);
	}
	if (load_at_perms && len > 6 && !strcmp(path + len - 6, "/perms")) {
		load_at_perms--;
		load_policy(load_progress);
	}
}

/*
 * Kernels before Linux 5.10 empty the "class" directory and fill it again
 * where it is. Have a lookup that has read the index of a class find the
 * permissions gone, and put them back for the next one.
 */
static int open_perms_away(int dirfd, const char *path, int flags)
{
	char perms[128], away[128];
	int fd, saved_errno;

	snprintf(perms, sizeof(perms), "%s/class/%s", root, path);
	snprintf(away, sizeof(away), "%s/away", root);
	assert(rename(perms, away) == 0);
	fd = __real_openat(dirfd, path, flags);
	saved_errno = errno;
	assert(rename(away, perms) == 0);
	errno = saved_errno;
	return fd;
}

int __wrap_openat(int dirfd, const char *path, int flags, ...)
{
	size_t len = strlen(path);

	load_before_index(path);
	if (perms_away && len > 6 && !strcmp(path + len - 6, "/perms")) {
		perms_away--;
		return open_perms_away(dirfd, path, flags);
	}
	return __real_openat(dirfd, path, flags);
}

int __wrap_openat64(int dirfd, const char *path, int flags, ...)
{
	/* the same without a mode */
	return __wrap_openat(dirfd, path, flags);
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
	 * A policy load empties the class cache. With few descriptors left
	 * the next lookup does not get to the class, or to its permissions.
	 * That is a failure, not a class that the policy does not define.
	 */
	for (unsigned spare = 1; spare <= 2; spare++) {
		selinux_flush_class_cache();
		exhaust_descriptors(spare);
		errno = 0;
		assert(string_to_security_class("service") == 0);
		assert(errno == EMFILE);
		release_descriptors();
	}
	/* With two it reads the class index but none of its permissions. */
	selinux_flush_class_cache();
	exhaust_descriptors(2);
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

	/*
	 * A policy load replaces the classes and removes the old ones, name
	 * by name. A lookup that has the permissions of a class open then
	 * misses some: at once, with the directory still there, or when the
	 * removed directory reports its end. They are not unknown: the class
	 * is read again, at whatever point of the lookup and of the load the
	 * two meet, and the access is denied as the policy says.
	 */
	load_policy(REMOVED);
	for (enum progress progress = EXCHANGED; progress <= REMOVED;
	     progress++) {
		if (progress == CLASS_UNREADABLE)
			continue;
		/* ".", "..", five permissions and the end */
		for (int at = 0; at < 8; at++) {
			selinux_flush_class_cache();
			load_progress = progress;
			load_at = at;
			errno = 0;
			assert(selinux_check_access(SCON, TCON, "service",
						    "start", NULL) == -1);
			assert(errno == EACCES && load_at == -1);
			assert(string_to_av_perm(
				       string_to_security_class("service"),
				       "start") != 0);
			cases++;
		}

		/*
		 * Nor is the class unknown when the load came while the
		 * lookup was on its way to the index, once or twice in a row.
		 */
		for (int loads = 1; loads <= 2; loads++) {
			selinux_flush_class_cache();
			load_at_index = loads;
			errno = 0;
			assert(selinux_check_access(SCON, TCON, "service",
						    "start", NULL) == -1);
			assert(errno == EACCES && load_at_index == 0);
			cases++;
		}

		/* Nor when it came between the index and the permissions. */
		for (int loads = 1; loads <= 2; loads++) {
			selinux_flush_class_cache();
			load_at_perms = loads;
			errno = 0;
			assert(selinux_check_access(SCON, TCON, "service",
						    "start", NULL) == -1);
			assert(errno == EACCES && load_at_perms == 0);
			cases++;
		}

		/* A class that no policy defines stays unknown. */
		selinux_flush_class_cache();
		load_at_index = 1;
		errno = 0;
		assert(string_to_security_class("nosuchclass") == 0);
		assert(errno == EINVAL && load_at_index == 0);
		cases++;

		/* A lookup that keeps being overtaken by a load fails. */
		selinux_flush_class_cache();
		load_at = 0;
		load_again = 1;
		decisions = 0;
		errno = 0;
		assert(selinux_check_access(SCON, TCON, "service", "start",
					    NULL) == -1);
		assert(errno == ESTALE && decisions == 0);
		load_at = -1;
		load_again = 0;
		load_at_index = 100;
		errno = 0;
		assert(string_to_security_class("service") == 0);
		assert(errno == ESTALE && load_at_index == 96);
		errno = 0;
		assert(string_to_security_class("nosuchclass") == 0);
		assert(errno == ESTALE && load_at_index == 92);
		load_at_index = 0;
		assert(string_to_security_class("service") != 0);
		cases += 3;
	}
	load_policy(REMOVED);

	/*
	 * A load that leaves the "class" directory in place and takes the
	 * permissions of a class away after its index was read: the class is
	 * read again as well, and the lookup fails if that keeps happening.
	 */
	selinux_flush_class_cache();
	perms_away = 1;
	errno = 0;
	assert(selinux_check_access(SCON, TCON, "service", "start", NULL) ==
	       -1);
	assert(errno == EACCES && perms_away == 0);
	selinux_flush_class_cache();
	perms_away = 100;
	errno = 0;
	assert(string_to_security_class("service") == 0);
	assert(errno == ESTALE && perms_away == 96);
	perms_away = 0;
	assert(string_to_security_class("service") != 0);
	cases += 2;

	/*
	 * A lookup that cannot tell whether the classes were replaced fails,
	 * here at the end of the permissions. Root can always tell.
	 */
	if (geteuid() != 0) {
		char class_dir[64];

		selinux_flush_class_cache();
		load_progress = CLASS_UNREADABLE;
		load_at = 7;
		errno = 0;
		assert(string_to_security_class("service") == 0);
		assert(errno == EACCES && load_at == -1);
		snprintf(class_dir, sizeof(class_dir), "%s/class", root);
		assert(chmod(class_dir, 0700) == 0);
		assert(string_to_security_class("service") != 0);
		cases++;

		/*
		 * The directories above a class only need to be searched,
		 * as for a lookup by pathname.
		 */
		for (int i = 0; i < 3; i++) {
			selinux_flush_class_cache();
			assert(chmod(root, i == 1 ? 0700 : 0111) == 0);
			assert(chmod(class_dir, i == 0 ? 0700 : 0111) == 0);
			errno = 0;
			/* 1 and 1 with the mapping that is set above */
			assert(string_to_security_class("service") == 1);
			assert(string_to_av_perm(1, "start") == 1);
			assert(string_to_security_class("nosuchclass") == 0);
			assert(errno == EINVAL);
			cases++;
		}
		assert(chmod(root, 0700) == 0);
		assert(chmod(class_dir, 0700) == 0);
	}

	assert(nftw(root, rm, 8, FTW_DEPTH | FTW_PHYS) == 0);
	printf("class lookup failure: 6 descriptor-exhaustion cases, %u policy-load cases and unknown-class controls passed\n",
	       cases);
	return 0;
}
