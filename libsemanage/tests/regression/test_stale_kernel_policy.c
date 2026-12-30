/* SPDX-License-Identifier: CC0-1.0 */
/*
 * The kernel policy is installed as policy.N, with N the configured
 * policy-version, and policy loading takes the highest N that it finds.
 * After policy-version is lowered, the policy with the higher version must
 * not stay in the way of the ones installed from then on, and the installed
 * file has to hold a policy of the version in its name.  A policy of the
 * vendor with a higher version cannot be moved: the commit is refused.
 *
 * The policies of a higher version are kept with the installed files that
 * the commit replaces, and are removed from the policy directory before the
 * policy is loaded.  They are put back if the commit fails: the same files,
 * and not while one of them is missing where it is kept.
 *
 * The code that does this is compiled here, with readdir(), fopen(),
 * linkat() and unlink() of the test, to have a directory that cannot be
 * read to its end, a policy whose version cannot be read, and policies
 * that cannot be kept, removed or put back.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <ftw.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/selinux.h>
#include <sepol/policydb.h>
#include <semanage/semanage.h>

static struct dirent *test_readdir(DIR *dir);
static FILE *test_fopen(const char *path, const char *mode);
static int test_linkat(int olddirfd, const char *oldpath, int newdirfd,
		       const char *newpath, int flags);
static int test_unlink(const char *path);
static int test_rmdir(const char *path);
static int test_fstatat(int dirfd, const char *path, struct stat *sb,
			int flags);
#define fstatat test_fstatat
#define rmdir test_rmdir
#define readdir test_readdir
#define fopen test_fopen
#define linkat test_linkat
#define unlink test_unlink
#include "../../src/semanage_store.c"
#undef fstatat
#undef readdir
#undef fopen
#undef linkat
#undef unlink
#undef rmdir

#define STORE "test"
#define POLICY_DIR "etc/selinux/" STORE "/policy"
#define VENDOR_DIR "usr/lib/selinux/" STORE "/policy"
#define LOADED "load.sh.loaded"
#define RUNS "load.sh.runs"
#define REFUSE "load.sh.refuse"
#define STAGED_DIR "var/lib/selinux/final/" STORE "/policy"
#define SAVED "etc/selinux/" STORE "/.semanage-prev"
#define RECORD SAVED "/record"

/*
 * Stands for load_policy: keep a copy of the policy.N with the highest N,
 * count the runs, and fail while load.sh.refuse exists.  All paths are relative to the root
 * of the test store, which is the working directory.
 */
static const char loader[] =
	"PATH=/usr/bin:/bin\n"
	"echo run >> \"$0.runs\"\n"
	"best=\n"
	"for f in " POLICY_DIR "/policy.*; do\n"
	"	n=${f##*.}\n"
	"	case $n in ''|*[!0-9]*) continue;; esac\n"
	"	if [ -z \"$best\" ] || [ \"$n\" -gt \"${best##*.}\" ]; then\n"
	"		best=$f\n"
	"	fi\n"
	"done\n"
	"rm -f \"$0.loaded\"\n"
	"[ -n \"$best\" ] && cp \"$best\" \"$0.loaded\"\n"
	"test ! -e \"$0.refuse\"\n";

static const char conf[] =
	"module-store = direct\n"
	"disable-genhomedircon = true\n"
	"relabel_store = false\n"
	"[load_policy]\npath = /bin/sh\nargs = load.sh\n[end]\n"
	"[sefcontext_compile]\npath = /bin/true\nargs = $@\n[end]\n";

static char base[] =
	"(handleunknown allow)\n"
	"(mls true)\n"
	"(class file (read write))\n"
	"(classorder (file))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(user system_u)\n"
	"(role system_r)\n"
	"(type kernel_t)\n"
	"(userrole system_u system_r)\n"
	"(userlevel system_u (s0))\n"
	"(userrange system_u ((s0) (s0)))\n"
	"(roletype system_r kernel_t)\n"
	"(sidcontext kernel (system_u system_r kernel_t ((s0) (s0))))\n"
	"(boolean flag false)\n"
	"(allow kernel_t self (file (read)))\n";

static char extra[] = "(allow kernel_t self (file (write)))\n";

#define MESSAGES "messages"

/* The messages are not shown, but kept for the test to look at. */
__attribute__((format(printf, 3, 4))) static void
mute(void *arg, semanage_handle_t *sh, const char *fmt, ...)
{
	FILE *fp = fopen(MESSAGES, "ae");
	va_list ap;

	(void)arg;
	(void)sh;
	assert(fp);
	va_start(ap, fmt);
	vfprintf(fp, fmt, ap);
	va_end(ap);
	fputc('\n', fp);
	assert(fclose(fp) == 0);
}

static int remove_entry(const char *path, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

static void write_file(const char *path, const char *text)
{
	FILE *fp = fopen(path, "we");

	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

static char *read_file(const char *path, size_t *len)
{
	FILE *fp = fopen(path, "re");
	char *data;
	long size;

	if (!fp)
		return NULL;
	assert(fseek(fp, 0, SEEK_END) == 0);
	size = ftell(fp);
	assert(size >= 0);
	rewind(fp);
	data = malloc(size + 1);
	assert(data);
	assert(fread(data, 1, size, fp) == (size_t)size);
	assert(fclose(fp) == 0);
	*len = size;
	return data;
}

static bool same_file(const char *a, const char *b)
{
	size_t alen = 0, blen = 0;
	char *adata = read_file(a, &alen), *bdata = read_file(b, &blen);
	bool same = adata && bdata && alen == blen &&
		    !memcmp(adata, bdata, alen);

	free(adata);
	free(bdata);
	return same;
}

/* Path of a file in the policy directory that the test store installs into. */
static const char *policy_file(const char *suffix)
{
	static char path[PATH_MAX];

	snprintf(path, sizeof(path), POLICY_DIR "/policy.%s", suffix);
	return path;
}

static const char *policy_vers(int vers)
{
	char suffix[32];

	snprintf(suffix, sizeof(suffix), "%d", vers);
	return policy_file(suffix);
}

/* Where a policy of a higher version is kept while a commit is not through. */
static const char *policy_kept(int vers)
{
	static char path[PATH_MAX];

	snprintf(path, sizeof(path), SAVED "/policy/policy.%d", vers);
	return path;
}

static bool same_inode(const char *a, const char *b)
{
	struct stat sa, sb;

	return lstat(a, &sa) == 0 && lstat(b, &sb) == 0 &&
	       sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

static bool exists(const char *path)
{
	return access(path, F_OK) == 0;
}

static bool has_text(const char *path, const char *text)
{
	size_t len = 0;
	char *data = read_file(path, &len);
	bool same = data && len == strlen(text) && !memcmp(data, text, len);

	free(data);
	return same;
}

static const char *vendor_vers(int vers)
{
	static char path[PATH_MAX];

	snprintf(path, sizeof(path), VENDOR_DIR "/policy.%d", vers);
	return path;
}

/* What the commits of run() are to meet. */
static int fail_scan; /* an error at this call of readdir(), once */
static bool fail_header; /* a policy to install that cannot be read, once */
static int fail_keep; /* the policy of this version cannot be kept */
static int fail_unlink; /* nor can this one be removed once it is kept */
static int fail_record; /* an error at this removal of the record, once */
static bool fail_record_on; /* and at each one after it */
static int fail_link; /* nor can this one be put back */
static const char *fail_rmdir; /* this directory cannot be removed */

static int fail_stat; /* no policy up to this version can be looked at */
static int fail_stat_errno; /* with this error */

static bool is_policy_dir(int fd)
{
	struct stat policy_dir, sb;

	return stat(POLICY_DIR, &policy_dir) == 0 && fstat(fd, &sb) == 0 &&
	       sb.st_dev == policy_dir.st_dev && sb.st_ino == policy_dir.st_ino;
}

static int test_fstatat(int dirfd, const char *path, struct stat *sb, int flags)
{
	if (fail_stat && !strncmp(path, "policy.", 7) &&
	    path[7 + strspn(path + 7, "0123456789")] == '\0' &&
	    atoi(path + 7) <= fail_stat && is_policy_dir(dirfd)) {
		errno = fail_stat_errno;
		return -1;
	}
	return fstatat(dirfd, path, sb, flags);
}

static struct dirent *test_readdir(DIR *dir)
{
	if (fail_scan && is_policy_dir(dirfd(dir)) && --fail_scan == 0) {
		errno = EIO;
		return NULL;
	}
	return readdir(dir);
}

static FILE *test_fopen(const char *path, const char *mode)
{
	if (fail_header && strstr(path, "/" STAGED_DIR "/policy.")) {
		fail_header = false;
		errno = EIO;
		return NULL;
	}
	return fopen(path, mode);
}

/* Whether a path is that of the policy of this version in the policy
 * directory, with what comes after it. */
static bool names_policy(const char *path, int vers, const char *after)
{
	char expected[PATH_MAX];
	size_t len, plen = strlen(path);

	len = snprintf(expected, sizeof(expected),
		       "/" POLICY_DIR "/policy.%d%s", vers, after);
	return vers && plen >= len && !strcmp(path + plen - len, expected);
}

static int test_linkat(int olddirfd, const char *oldpath, int newdirfd,
		       const char *newpath, int flags)
{
	char kept[PATH_MAX];
	size_t len, plen = strlen(oldpath);

	/* into the directory of the kept files, and from the file there to
	 * the link that is renamed to the installed one */
	len = snprintf(kept, sizeof(kept), "/" SAVED "/policy/policy.%d",
		       fail_link);
	if (names_policy(oldpath, fail_keep, "") ||
	    (fail_link && plen >= len && !strcmp(oldpath + plen - len, kept) &&
	     strstr(newpath, "/" SAVED "/link.tmp"))) {
		errno = EPERM;
		return -1;
	}
	return linkat(olddirfd, oldpath, newdirfd, newpath, flags);
}

static int test_unlink(const char *path)
{
	size_t len = strlen(path);

	if (names_policy(path, fail_unlink, "")) {
		errno = EPERM;
		return -1;
	}
	if (fail_record && len >= sizeof(RECORD) &&
	    !strcmp(path + len - (sizeof(RECORD) - 1), RECORD)) {
		if (fail_record == 1) {
			if (!fail_record_on)
				fail_record = 0;
			errno = EPERM;
			return -1;
		}
		fail_record--;
	}
	return unlink(path);
}

static int test_rmdir(const char *path)
{
	size_t len = strlen(path), flen = fail_rmdir ? strlen(fail_rmdir) : 0;

	if (flen && len >= flen && !strcmp(path + len - flen, fail_rmdir)) {
		errno = EBUSY;
		return -1;
	}
	return rmdir(path);
}

/* Whether a message with this text was written. */
static bool has_message(const char *text)
{
	size_t len = 0;
	char *data = read_file(MESSAGES, &len);
	bool found = data && memmem(data, len, text, strlen(text));

	free(data);
	return found;
}

/* How often load_policy was run. */
static unsigned int runs(void)
{
	size_t len = 0, i;
	char *data = read_file(RUNS, &len);
	unsigned int num = 0;

	for (i = 0; data && i < len; i++)
		if (data[i] == '\n')
			num++;
	free(data);
	return num;
}

/* The number of calls of readdir() that read a directory to its end. */
static int entries(const char *path)
{
	DIR *dir = opendir(path);
	int num = 1;

	assert(dir);
	while (readdir(dir))
		num++;
	assert(closedir(dir) == 0);
	return num;
}

/* The version that a binary policy says it has, 0 if it is none. */
static unsigned int image_vers(const char *path)
{
	size_t len = 0;
	unsigned char *data = (unsigned char *)read_file(path, &len);
	unsigned int vers = 0;
	size_t at;

	if (data && len >= 8) {
		at = 8 + (data[4] | data[5] << 8 | data[6] << 16 |
			  (size_t)data[7] << 24);
		if (at + 4 <= len)
			vers = data[at] | data[at + 1] << 8 |
			       data[at + 2] << 16 |
			       (unsigned int)data[at + 3] << 24;
	}
	free(data);
	return vers;
}

/* Whether the policy directory has a policy that the loader looks for. */
static bool has_policy(void)
{
	int vers;

	for (vers = sepol_policy_kern_vers_min();
	     vers <= sepol_policy_kern_vers_max() + 1; vers++)
		if (exists(policy_vers(vers)))
			return true;
	return false;
}

/* What a commit changes */
enum change {
	BASE, /* install the base module */
	MODULE, /* install another module */
	BOOLEAN_ON, /* set a boolean: the modules are not built again */
	BOOLEAN_OFF,
	NOTHING, /* begin a transaction, if one begins, and give it up */
};

static void set_boolean(semanage_handle_t *sh, int value)
{
	semanage_bool_key_t *key;
	semanage_bool_t *boolean;

	assert(semanage_bool_key_create(sh, "flag", &key) >= 0);
	assert(semanage_bool_create(sh, &boolean) >= 0);
	assert(semanage_bool_set_name(sh, boolean, "flag") >= 0);
	semanage_bool_set_value(boolean, value);
	assert(semanage_bool_modify_local(sh, key, boolean) >= 0);
	semanage_bool_free(boolean);
	semanage_bool_key_free(key);
}

/*
 * Commit with policy-version set to vers in semanage.conf, or left at its
 * default if vers is 0.  Returns what semanage_commit() returns, or for no
 * change what semanage_begin_transaction() returns.
 */
static int commit(int vers, enum change change)
{
	semanage_handle_t *sh;
	FILE *fp;
	int rc;

	fp = fopen("etc/selinux/semanage.conf", "we");
	assert(fp);
	assert(fputs(conf, fp) >= 0);
	if (vers)
		assert(fprintf(fp, "policy-version = %d\n", vers) > 0);
	assert(fclose(fp) == 0);

	sh = semanage_handle_create();
	assert(sh);
	semanage_msg_set_callback(sh, mute, NULL);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 1);
	semanage_set_check_contexts(sh, 0);
	semanage_select_store(sh, STORE, SEMANAGE_CON_DIRECT);
	assert(semanage_connect(sh) >= 0);
	rc = semanage_begin_transaction(sh);
	assert(rc >= 0 || change == NOTHING);
	switch (change) {
	case BASE:
		assert(semanage_module_install(sh, base, strlen(base), "base",
					       "cil") >= 0);
		break;
	case MODULE:
		assert(semanage_module_install(sh, extra, strlen(extra),
					       "extra", "cil") >= 0);
		break;
	case BOOLEAN_ON:
	case BOOLEAN_OFF:
		set_boolean(sh, change == BOOLEAN_ON);
		break;
	case NOTHING:
		break;
	}
	if (change != NOTHING)
		rc = semanage_commit(sh);
	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	return rc;
}

/*
 * Commit in a process of its own, as semodule does, first with first and
 * then, if it is not negative, with second as policy-version.  Returns
 * whether the last commit succeeded.
 */
static bool run(const char *root, int first, int second, enum change change)
{
	int status;
	pid_t pid = fork();

	assert(pid >= 0);
	if (pid == 0) {
		char path[PATH_MAX];
		int rc;

		assert(semanage_set_root(root) == 0);
		/* The store is the one whose policy is loaded. */
		snprintf(path, sizeof(path), "%s/etc/selinux/" STORE, root);
		assert(selinux_set_policy_root(path) == 0);
		rc = commit(first, change);
		if (second >= 0) {
			assert(rc >= 0);
			/* a file that the second commit could remove */
			write_file(
				policy_vers(sepol_policy_kern_vers_max() + 1),
				"");
			rc = commit(second, change == BOOLEAN_ON ? BOOLEAN_OFF :
								   BOOLEAN_ON);
		}
		_exit(rc >= 0 ? 0 : 1);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) <= 1);
	return WEXITSTATUS(status) == 0;
}

int main(void)
{
	char root[] = "/tmp/semanage-stale-policy-XXXXXX";
	int max = sepol_policy_kern_vers_max();
	/* the highest version that the policy loader takes */
	int loadable = security_policyvers() > max ? security_policyvers() :
						     max;
	unsigned int before;
	char path[PATH_MAX];

	assert(max - 2 >= sepol_policy_kern_vers_min());
	assert(mkdtemp(root));
	assert(chdir(root) == 0);
	assert(mkdir("etc", 0700) == 0);
	assert(mkdir("etc/selinux", 0700) == 0);
	assert(mkdir("var", 0700) == 0);
	assert(mkdir("var/lib", 0700) == 0);
	assert(mkdir("var/lib/selinux", 0700) == 0);
	write_file("load.sh", loader);

	/*
	 * The first policy of a store is loaded, and then the commit cannot
	 * be completed: the record of the files of before, which it looks
	 * for when it begins, cannot be removed when it is through.  Nothing
	 * of it stays installed, and there is no policy of before to load in
	 * its place: the commit says that the policy which is running may
	 * not be the installed one.
	 */
	fail_record = 2;
	assert(!run(root, 0, -1, BASE));
	fail_record = 0;
	assert(runs() == 1);
	assert(!exists(policy_vers(max)));
	assert(!exists(SAVED));
	assert(has_message("may still be loaded"));
	assert(!has_message("The next transaction tries again."));

	/*
	 * The same when the record cannot be removed at all.  The commit
	 * cannot say then that nothing of it stays installed, which the next
	 * transaction looks at, but it still says what it knows of the
	 * policy that is running.
	 */
	assert(unlink(MESSAGES) == 0);
	fail_record = 2;
	fail_record_on = true;
	assert(!run(root, 0, -1, BASE));
	fail_record = 0;
	fail_record_on = false;
	assert(runs() == 2);
	assert(!exists(policy_vers(max)));
	assert(exists(RECORD));
	assert(has_message("The next transaction tries again."));
	assert(has_message("may still be loaded"));

	/* The default policy-version installs the highest version. */
	assert(run(root, 0, -1, BASE));
	assert(!exists(SAVED));
	assert(image_vers(policy_vers(max)) == (unsigned int)max);
	assert(same_file(LOADED, policy_vers(max)));

	/*
	 * policy-version is lowered and a boolean is set, which does not
	 * build the modules again.  The policy that is installed has the
	 * new version, and it is the one that is loaded: no policy with a
	 * higher version is left, nor what an interrupted commit has left
	 * where the files are kept.  Anything else in the directory is kept.
	 */
	write_file(policy_vers(max + 1), "");
	assert(mkdir(SAVED, 0700) == 0);
	assert(mkdir(SAVED "/policy", 0700) == 0);
	write_file(policy_kept(max + 2), "");
	write_file(policy_vers(max - 2), "");
	write_file(policy_file("bak"), "");
	write_file(policy_file("1000.bak"), "");
	assert(run(root, max - 1, -1, BOOLEAN_ON));
	assert(image_vers(policy_vers(max - 1)) == (unsigned int)max - 1);
	assert(!exists(policy_vers(max)));
	assert(!exists(policy_vers(max + 1)));
	assert(!exists(policy_vers(max + 2)));
	assert(!exists(SAVED));
	assert(exists(policy_vers(max - 2)));
	assert(exists(policy_file("bak")));
	assert(exists(policy_file("1000.bak")));
	assert(same_file(LOADED, policy_vers(max - 1)));

	/*
	 * A commit that fails when its policy is loaded leaves the policy
	 * directory as it was, with the policy of the higher version: the
	 * file that it was, not a copy.
	 */
	assert(unlink(policy_vers(max - 2)) == 0);
	assert(link(policy_vers(max - 1), "saved") == 0);
	write_file(REFUSE, "");
	assert(!run(root, max - 2, -1, MODULE));
	assert(!exists(policy_vers(max - 2)));
	assert(same_inode("saved", policy_vers(max - 1)));
	assert(unlink(REFUSE) == 0);
	assert(unlink("saved") == 0);

	/* The same commit goes through when the policy can be loaded. */
	assert(run(root, max - 2, -1, MODULE));
	assert(image_vers(policy_vers(max - 2)) == (unsigned int)max - 2);
	assert(!exists(policy_vers(max - 1)));
	assert(!exists(SAVED));
	assert(same_file(LOADED, policy_vers(max - 2)));

	/*
	 * Raising it again builds a policy of the higher version and keeps
	 * the lower one, which is not used as long as the new one is there.
	 */
	assert(run(root, 0, -1, BOOLEAN_OFF));
	assert(image_vers(policy_vers(max)) == (unsigned int)max);
	assert(exists(policy_vers(max - 2)));
	assert(same_file(LOADED, policy_vers(max)));

	/*
	 * The directory cannot be read to its end, at its first entry or
	 * where its end would be, the version of the policy to install
	 * cannot be read, or a policy with a higher version cannot be kept:
	 * the commit fails before anything is changed.  One of them cannot
	 * be removed, before or after the other one was: the commit fails,
	 * and the one that was removed is back.  The directory is as it
	 * was.
	 */
	assert(link(policy_vers(max), "saved") == 0);
	assert(link("saved", policy_vers(max + 1)) == 0);
	fail_scan = 1;
	assert(!run(root, max - 1, -1, BOOLEAN_ON));
	fail_scan = entries(POLICY_DIR);
	assert(!run(root, max - 1, -1, BOOLEAN_ON));
	fail_scan = 0;
	fail_header = true;
	assert(!run(root, max - 1, -1, BOOLEAN_ON));
	fail_header = false;
	fail_keep = max;
	assert(!run(root, max - 1, -1, BOOLEAN_ON));
	fail_keep = max + 1;
	assert(!run(root, max - 1, -1, BOOLEAN_ON));
	fail_keep = 0;
	assert(!exists(policy_vers(max - 1)));
	fail_unlink = max;
	assert(!run(root, max - 1, -1, BOOLEAN_ON));
	fail_unlink = max + 1;
	assert(!run(root, max - 1, -1, BOOLEAN_ON));
	fail_unlink = 0;
	assert(same_inode("saved", policy_vers(max)));
	assert(same_inode("saved", policy_vers(max + 1)));
	assert(!exists(policy_vers(max - 1)));
	assert(same_file(LOADED, policy_vers(max)));
	assert(!exists(SAVED));

	/*
	 * A policy of the vendor with a higher version than the one to
	 * install would be loaded in its place.  The commit is refused
	 * before anything is changed, and the file of the vendor is left.
	 * One of the same version, a lower one or one that cannot be loaded
	 * is not in the way, nor is a file that the policy loader does not
	 * look for: it writes the version as a plain number.
	 */
	assert(mkdir("usr", 0700) == 0);
	assert(mkdir("usr/lib", 0700) == 0);
	assert(mkdir("usr/lib/selinux", 0700) == 0);
	assert(mkdir("usr/lib/selinux/" STORE, 0700) == 0);
	assert(mkdir(VENDOR_DIR, 0700) == 0);
	write_file(vendor_vers(max), "vendor");
	assert(!run(root, max - 1, -1, BOOLEAN_ON));
	assert(same_inode("saved", policy_vers(max)));
	assert(exists(policy_vers(max + 1)));
	assert(!exists(policy_vers(max - 1)));
	assert(same_file(LOADED, policy_vers(max)));
	assert(unlink("saved") == 0);
	assert(unlink(vendor_vers(max)) == 0);
	write_file(vendor_vers(max - 1), "vendor");
	write_file(vendor_vers(max - 2), "vendor");
	write_file(vendor_vers(loadable + 1), "vendor");
	write_file(VENDOR_DIR "/policy.bak", "vendor");
	snprintf(path, sizeof(path), VENDOR_DIR "/policy.0%d", max);
	write_file(path, "vendor");
	assert(run(root, max - 1, -1, BOOLEAN_ON));
	assert(image_vers(policy_vers(max - 1)) == (unsigned int)max - 1);
	assert(!exists(policy_vers(max)));
	assert(!exists(policy_vers(max + 1)));
	assert(same_file(LOADED, policy_vers(max - 1)));
	assert(exists(vendor_vers(max - 1)));
	assert(exists(vendor_vers(max - 2)));
	assert(exists(vendor_vers(loadable + 1)));
	assert(!exists(SAVED));

	/*
	 * A policy that was removed cannot be put back after the load has
	 * failed: no policy is loaded a second time, as the files are not
	 * those of before, and what the commit has kept stays, with its
	 * record.
	 */
	write_file(policy_vers(max), "current");
	write_file(REFUSE, "");
	fail_link = max;
	before = runs();
	assert(!run(root, max - 1, -1, BOOLEAN_OFF));
	fail_link = 0;
	assert(unlink(REFUSE) == 0);
	assert(runs() == before + 1);
	assert(!exists(policy_vers(max)));
	assert(has_text(policy_kept(max), "current"));
	assert(exists(RECORD));

	/*
	 * The kept policy is gone.  No transaction begins: neither with
	 * its name free, which would leave the policy of the lower version
	 * to be loaded as that of before, nor with a file that has its
	 * name, which cannot be told to be the one of before.  Nothing is
	 * loaded, and the record stays.
	 */
	assert(rename(policy_kept(max), "away") == 0);
	assert(!run(root, max - 1, -1, NOTHING));
	write_file(policy_vers(max), "another");
	assert(!run(root, max - 1, -1, NOTHING));
	assert(has_text(policy_vers(max), "another"));
	assert(unlink(policy_vers(max)) == 0);
	assert(runs() == before + 1);
	assert(exists(RECORD));

	/* Nor with a record that does not name it any more. */
	assert(rename(RECORD, "record") == 0);
	write_file(RECORD, "commit 1 2\nhigher /policy/policy.0\nend\n");
	assert(!run(root, max - 1, -1, NOTHING));
	write_file(RECORD, "commit 1 2\nhigher /policy/policy.099\nend\n");
	assert(!run(root, max - 1, -1, NOTHING));
	assert(rename("record", RECORD) == 0);
	assert(runs() == before + 1);

	/*
	 * With the kept policy where it was, the next transaction puts it
	 * back and loads the policy of before when it begins.  It has the
	 * policy-version of before the commit that failed again: the record
	 * names the files of that commit, not those of this transaction.
	 */
	assert(rename("away", policy_kept(max)) == 0);
	assert(run(root, 0, -1, NOTHING));
	assert(runs() == before + 2);
	assert(has_text(policy_vers(max), "current"));
	assert(has_text(LOADED, "current"));
	assert(!exists(SAVED));
	assert(run(root, max - 1, -1, BOOLEAN_OFF));
	assert(!exists(policy_vers(max)));
	assert(!exists(SAVED));
	assert(same_file(LOADED, policy_vers(max - 1)));
	assert(run(root, 0, -1, BOOLEAN_ON));
	assert(same_file(LOADED, policy_vers(max)));

	/*
	 * What a commit leaves behind when it is made cannot be removed: the
	 * store of before, or the directory that the files were installed
	 * from.  The commit is made all the same, and says so.
	 */
	assert(unlink(MESSAGES) == 0);
	fail_rmdir = "/var/lib/selinux/" STORE "/previous";
	assert(run(root, 0, -1, BOOLEAN_OFF));
	assert(has_message("The commit is made all the same."));
	assert(unlink(MESSAGES) == 0);
	fail_rmdir = "/var/lib/selinux/final/" STORE;
	assert(run(root, 0, -1, BOOLEAN_ON));
	assert(has_message("The commit is made all the same."));
	fail_rmdir = NULL;
	assert(!exists(SAVED));
	assert(same_file(LOADED, policy_vers(max)));
	assert(run(root, 0, -1, BOOLEAN_OFF));
	assert(run(root, 0, -1, BOOLEAN_ON));

	/*
	 * A commit installs its policy under a name that was free, as the
	 * first one does after policy-version is raised: the policy of
	 * before has a lower version, was not in its way and stays where it
	 * is.  It is the one to load again when the commit fails, although
	 * nothing was kept under the name of the policy of the commit.  The
	 * commit has loaded its policy and cannot be completed: its policy
	 * is removed, and the one of before is loaded.  The policies of the
	 * vendor are out of the way for this: they are looked at below.
	 */
	assert(rename(VENDOR_DIR, "vendor.away") == 0);
	assert(run(root, max - 1, -1, BOOLEAN_OFF));
	assert(!exists(policy_vers(max)));
	assert(same_file(LOADED, policy_vers(max - 1)));
	(void)unlink(MESSAGES);
	fail_record = 2;
	before = runs();
	assert(!run(root, 0, -1, BOOLEAN_ON));
	fail_record = 0;
	assert(runs() == before + 2);
	assert(!exists(policy_vers(max)));
	assert(same_file(LOADED, policy_vers(max - 1)));
	assert(!exists(SAVED));
	assert(!has_message("may still be loaded"));

	/*
	 * The policies of before cannot be looked at when the commit fails.
	 * One may be a policy all the same, so the loader is run for it.
	 * Only when they are no longer there is there no policy of before.
	 */
	(void)unlink(MESSAGES);
	fail_record = 2;
	fail_stat = max - 1;
	fail_stat_errno = EACCES;
	before = runs();
	assert(!run(root, 0, -1, BOOLEAN_ON));
	assert(runs() == before + 2);
	assert(!exists(policy_vers(max)));
	assert(same_file(LOADED, policy_vers(max - 1)));
	assert(!exists(SAVED));
	assert(!has_message("may still be loaded"));
	assert(has_message("Could not stat"));
	(void)unlink(MESSAGES);
	fail_record = 2;
	fail_stat_errno = ENOENT;
	before = runs();
	assert(!run(root, 0, -1, BOOLEAN_ON));
	fail_record = 0;
	fail_stat = 0;
	assert(runs() == before + 1);
	assert(!exists(policy_vers(max)));
	assert(!exists(SAVED));
	assert(has_message("may still be loaded"));
	assert(!has_message("Could not stat"));

	/*
	 * Its policy is refused, and so is the one of before then: that is
	 * all that is left, and the next transaction loads it.
	 */
	write_file(REFUSE, "");
	before = runs();
	assert(!run(root, 0, -1, BOOLEAN_ON));
	assert(runs() == before + 2);
	assert(!exists(policy_vers(max)));
	assert(exists(RECORD));
	assert(has_message("but the previous policy could not be reloaded"));
	assert(unlink(REFUSE) == 0);
	assert(run(root, max - 1, -1, NOTHING));
	assert(runs() == before + 3);
	assert(same_file(LOADED, policy_vers(max - 1)));
	assert(!exists(SAVED));
	assert(rename("vendor.away", VENDOR_DIR) == 0);

	/*
	 * A process keeps the paths of its first handle, so a second handle
	 * with a lower policy-version installs a policy of that version
	 * under the name of the first.  That file is not removed, and no
	 * other one is on its account.
	 */
	assert(run(root, 0, max - 1, BOOLEAN_ON));
	assert(image_vers(policy_vers(max)) == (unsigned int)max - 1);
	assert(exists(policy_vers(max + 1)));
	assert(!exists(SAVED));

	/*
	 * The same with a policy of the vendor and none of ours: the policy
	 * loader takes that one when the policy of the commit is removed.
	 * The loader of the test does not look there, so only its runs are
	 * counted.  Without the policy of the vendor there is none to load
	 * again, and the commit says so.
	 */
	(void)unlink(policy_vers(max - 2));
	(void)unlink(policy_vers(max - 1));
	assert(unlink(policy_vers(max)) == 0);
	assert(unlink(policy_vers(max + 1)) == 0);
	assert(!has_policy());
	assert(exists(vendor_vers(max - 1)));
	(void)unlink(MESSAGES);
	fail_record = 2;
	before = runs();
	assert(!run(root, 0, -1, BOOLEAN_OFF));
	fail_record = 0;
	assert(runs() == before + 2);
	assert(!has_policy());
	assert(!exists(SAVED));
	assert(!has_message("may still be loaded"));
	assert(unlink(vendor_vers(max - 1)) == 0);
	assert(unlink(vendor_vers(max - 2)) == 0);
	fail_record = 2;
	before = runs();
	assert(!run(root, 0, -1, BOOLEAN_OFF));
	fail_record = 0;
	assert(runs() == before + 1);
	assert(!exists(SAVED));
	assert(has_message("may still be loaded"));

	assert(chdir("/") == 0);
	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("Stale kernel policies: passed.\n");
	return 0;
}
