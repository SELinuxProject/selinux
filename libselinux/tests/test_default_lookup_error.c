/* SPDX-License-Identifier: CC0-1.0 */
/*
 * The default file_contexts inputs are looked up in the configuration
 * roots, here "admin" and "vendor", before they are opened. A lookup that
 * fails with anything but "no such file" or a refusal does not say that the
 * root has no such file: selabel_open() has to fail then, and must neither
 * take the input for missing nor take it from the other root. A refused
 * access check, "permission denied" or "operation not permitted", does not
 * say that the file is there, or that it cannot be read: a seccomp filter
 * for faccessat2(2) refuses every path. The input is then the first file in
 * the roots that can be opened, and a refusal is only reported for a file
 * that cannot be opened either, if no root has one that can. The same holds
 * where the file and its compiled form are chosen from: the newer one of
 * those that can be opened applies, whichever access checks are refused.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <stdarg.h>
#include <stddef.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <selinux/label.h>
/* Use private configuration roots without modifying host configuration. */
#include "../src/selinux_config.c"

int __real_faccessat(int dirfd, const char *path, int mode, int flags);
int __wrap_faccessat(int dirfd, const char *path, int mode, int flags);

static const char *suffixes[] = { "", ".local", ".homedirs", ".subs",
				  ".subs_dist" };
#define INPUTS (sizeof(suffixes) / sizeof(suffixes[0]))
/* Where the input is, and which lookup fails: one of them, or every one. */
enum where { VENDOR_ONLY, BOTH };
enum lookup { NONE, ADMIN, VENDOR, ADMIN_BIN, ALL };
/* A file of the admin root in the checks of the lookup itself. */
enum file { ABSENT, READABLE, UNREADABLE };

static const char *compiler;
static char fail_path[PATH_MAX];
static int fail_errno;
static bool fail_all;
static unsigned int hits, errors;
static char last_error[PATH_MAX + 128];

int __wrap_faccessat(int dirfd, const char *path, int mode, int flags)
{
	if (fail_errno && (fail_all || !strcmp(path, fail_path))) {
		hits++;
		errno = fail_errno;
		return -1;
	}
	return __real_faccessat(dirfd, path, mode, flags);
}

static int __attribute__((format(printf, 2, 3)))
log_callback(int type, const char *fmt, ...)
{
	va_list ap;

	if (type == SELINUX_ERROR) {
		errors++;
		va_start(ap, fmt);
		vsnprintf(last_error, sizeof(last_error), fmt, ap);
		va_end(ap);
	}
	return 0;
}

static void put(const char *root, const char *suffix, const char *text)
{
	char path[PATH_MAX];
	FILE *fp;

	snprintf(path, sizeof(path), "%s/contexts/files/file_contexts%s", root,
		 suffix);
	fp = fopen(path, "we");
	assert(fp && fputs(text, fp) >= 0 && fclose(fp) == 0);
}

/* Replace path by path.bin. */
static void compile(const char *path)
{
	int status;
	pid_t pid;

	pid = fork();
	assert(pid >= 0);
	if (!pid) {
		execl(compiler, compiler, path, (char *)NULL);
		_exit(127);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	assert(unlink(path) == 0);
}

static void root_dir(const char *root, bool create)
{
	char path[PATH_MAX];

	if (create) {
		assert(mkdir(root, 0700) == 0);
		snprintf(path, sizeof(path), "%s/contexts", root);
		assert(mkdir(path, 0700) == 0);
		snprintf(path, sizeof(path), "%s/contexts/files", root);
		assert(mkdir(path, 0700) == 0);
		return;
	}
	for (size_t i = 0; i < INPUTS; i++) {
		snprintf(path, sizeof(path),
			 "%s/contexts/files/file_contexts%s", root,
			 suffixes[i]);
		assert(unlink(path) == 0 || errno == ENOENT);
		strcat(path, ".bin");
		assert(unlink(path) == 0 || errno == ENOENT);
	}
	snprintf(path, sizeof(path), "%s/contexts/files", root);
	assert(rmdir(path) == 0);
	snprintf(path, sizeof(path), "%s/contexts", root);
	assert(rmdir(path) == 0);
	assert(rmdir(root) == 0);
}

/* The text of an input whose entries give /probe the type of its root. */
static const char *text(size_t input, const char *root)
{
	static char buf[256];

	if (input == 3 || input == 4)
		snprintf(buf, sizeof(buf), "/probe /%s\n", root);
	else
		snprintf(buf, sizeof(buf),
			 "/probe system_u:object_r:%s_t:s0\n"
			 "/admin system_u:object_r:admin_t:s0\n"
			 "/vendor system_u:object_r:vendor_t:s0\n",
			 input ? root : "base");
	return buf;
}

static void roots(char *tmp, char *admin, char *vendor, size_t len)
{
	assert(mkdtemp(tmp));
	snprintf(admin, len, "%s/admin", tmp);
	snprintf(vendor, len, "%s/vendor", tmp);
	root_dir(admin, true);
	root_dir(vendor, true);
	assert(selinux_set_policy_root(admin) == 0);
	selinux_policyroots[1] = strdup(vendor);
	assert(selinux_policyroots[1]);
}

static void run(size_t input, enum where where, enum lookup lookup, int error)
{
	char tmp[] = "/tmp/selinux-lookup-error-XXXXXX";
	char admin[256], vendor[256];
	struct selabel_handle *h;

	roots(tmp, admin, vendor, sizeof(admin));

	/* file_contexts itself is the input, or is where the admin has it */
	if (input)
		put(admin, "", text(0, "base"));
	put(vendor, suffixes[input], text(input, "vendor"));
	if (where == BOTH)
		put(admin, suffixes[input], text(input, "admin"));

	snprintf(fail_path, sizeof(fail_path),
		 "%s/contexts/files/file_contexts%s%s",
		 lookup == VENDOR ? vendor : admin, suffixes[input],
		 lookup == ADMIN_BIN ? ".bin" : "");
	fail_errno = lookup == NONE ? 0 : error;
	fail_all = lookup == ALL;
	hits = errors = 0;
	errno = 0;
	h = selabel_open(SELABEL_CTX_FILE, NULL, 0);
	fail_errno = 0;

	if (lookup == NONE || (lookup == VENDOR && where == BOTH) ||
	    error == EPERM || error == EACCES) {
		/*
		 * Found before the lookup that fails, or the access check
		 * is refused: the input applies, from the first root that
		 * has it, whichever checks are refused.
		 */
		const char *type = where == BOTH ? ":admin_t:" : ":vendor_t:";
		char *context = NULL;

		if (!input)
			type = ":base_t:";
		assert(h && errors == 0);
		if (lookup == NONE || (lookup == VENDOR && where == BOTH))
			assert(hits == 0);
		else
			assert(hits >= 1);
		assert(selabel_lookup_raw(h, &context, "/probe", S_IFREG) == 0);
		assert(strstr(context, type));
		freecon(context);
		selabel_close(h);
	} else {
		char message[sizeof(last_error)];

		assert(h == NULL && errno == error);
		assert(hits == 1 && errors == 1);
		/* The file that the lookup failed for, be it the .bin. */
		snprintf(message, sizeof(message),
			 "%s:  cannot be looked up:  %s\n", fail_path,
			 strerror(error));
		assert(!strcmp(last_error, message));
	}

	root_dir(admin, false);
	root_dir(vendor, false);
	assert(rmdir(tmp) == 0);
}

/*
 * The lookup of one file fails with @error: of the input in one root, or
 * of its compiled form. Returns the number of cases.
 */
static unsigned int one_lookup(size_t input, int error)
{
	/* An input that only the vendor has, e.g. .subs_dist */
	run(input, VENDOR_ONLY, VENDOR, error);
	run(input, VENDOR_ONLY, ADMIN, error);
	run(input, BOTH, ADMIN, error);
	run(input, BOTH, VENDOR, error);
	/* The substitution files have no compiled form. */
	if (input >= 3)
		return 4;
	run(input, VENDOR_ONLY, ADMIN_BIN, error);
	return 5;
}

/*
 * An input that the admin root has as a text file and in a compiled form
 * that gives /probe another type, one of them older than the other, while
 * the access check of one of them or of every file is refused. Both can be
 * opened, so the newer one applies, as it does without the refusal, and
 * neither the older one nor the file of the vendor root does.
 */
static void siblings(size_t input, bool bin_newer, enum lookup lookup,
		     int error)
{
	char tmp[] = "/tmp/selinux-lookup-error-XXXXXX";
	char admin[256], vendor[256], file[PATH_MAX - 8], bin[PATH_MAX];
	struct timespec times[2] = { { 0, UTIME_OMIT }, { 0, 0 } };
	const char *type = input ? ":admin_t:" : ":base_t:";
	struct selabel_handle *h;
	char *context = NULL;

	roots(tmp, admin, vendor, sizeof(admin));

	if (input)
		put(admin, "", text(0, "base"));
	put(vendor, suffixes[input], text(input, "vendor"));
	snprintf(file, sizeof(file), "%s/contexts/files/file_contexts%s", admin,
		 suffixes[input]);
	snprintf(bin, sizeof(bin), "%s.bin", file);
	put(admin, suffixes[input], text(1, "bin"));
	compile(file);
	put(admin, suffixes[input], text(input, "admin"));
	times[1].tv_sec = time(NULL) - 100;
	assert(utimensat(AT_FDCWD, bin_newer ? file : bin, times, 0) == 0);

	snprintf(fail_path, sizeof(fail_path), "%s",
		 lookup == ADMIN_BIN ? bin : file);
	fail_errno = lookup == NONE ? 0 : error;
	fail_all = lookup == ALL;
	hits = errors = 0;
	h = selabel_open(SELABEL_CTX_FILE, NULL, 0);
	fail_errno = 0;

	assert(h && errors == 0);
	assert(lookup == NONE ? hits == 0 : hits >= 1);
	assert(selabel_lookup_raw(h, &context, "/probe", S_IFREG) == 0);
	assert(strstr(context, bin_newer ? ":bin_t:" : type));
	freecon(context);
	selabel_close(h);

	assert(unlink(bin) == 0);
	root_dir(admin, false);
	root_dir(vendor, false);
	assert(rmdir(tmp) == 0);
}

/*
 * An input that the admin root only has as a .bin, which is a link to
 * itself or may not be read, and that the vendor root does not have in the
 * latter case: the message names the .bin, not the text file next to it
 * that does not exist.
 */
static void blamed(size_t input, bool loop)
{
	char tmp[] = "/tmp/selinux-lookup-error-XXXXXX";
	char admin[256], vendor[256], bin[PATH_MAX];
	char message[sizeof(last_error)];
	char suffix[32];

	roots(tmp, admin, vendor, sizeof(admin));

	if (input)
		put(admin, "", text(0, "base"));
	snprintf(suffix, sizeof(suffix), "%s.bin", suffixes[input]);
	snprintf(bin, sizeof(bin), "%s/contexts/files/file_contexts%s", admin,
		 suffix);
	if (loop) {
		put(vendor, suffixes[input], text(input, "vendor"));
		assert(symlink(bin, bin) == 0);
	} else {
		/* Not a compiled file, but it cannot be read anyway. */
		put(admin, suffix, text(input, "admin"));
		assert(chmod(bin, 0) == 0);
	}

	errors = 0;
	errno = 0;
	assert(selabel_open(SELABEL_CTX_FILE, NULL, 0) == NULL);
	assert(errno == (loop ? ELOOP : EACCES) && errors == 1);
	snprintf(message, sizeof(message), "%s:  cannot be %s:  %s\n", bin,
		 loop ? "looked up" : "loaded", strerror(errno));
	assert(!strcmp(last_error, message));

	root_dir(admin, false);
	root_dir(vendor, false);
	assert(rmdir(tmp) == 0);
}

/*
 * What the lookup itself returns if access checks are refused, for a file
 * and its compiled form that the admin root has, has not, or has without
 * the permission to read them: the first file that can be opened, else the
 * path and the error of the first file that cannot be opened for lack of
 * permission, else that there is no file. Which checks are refused, and
 * how, makes no difference.
 */
static void resolve(enum file file, enum file bin, bool vendor_has,
		    enum lookup lookup, int error)
{
	char tmp[] = "/tmp/selinux-lookup-error-XXXXXX";
	char admin[256], vendor[256], path[PATH_MAX], other[PATH_MAX];
	char out[PATH_MAX], bin_path[PATH_MAX + 8];
	const char *suffix = ".local";
	int rc;

	roots(tmp, admin, vendor, sizeof(admin));

	snprintf(path, sizeof(path), "%s/contexts/files/file_contexts%s", admin,
		 suffix);
	snprintf(other, sizeof(other), "%s/contexts/files/file_contexts%s",
		 vendor, suffix);
	snprintf(bin_path, sizeof(bin_path), "%s.bin", path);
	if (file != ABSENT) {
		put(admin, suffix, text(1, "admin"));
		assert(chmod(path, file == READABLE ? 0600 : 0) == 0);
	}
	if (bin != ABSENT) {
		/* Not a compiled file, but it is not read here. */
		put(admin, ".local.bin", text(1, "admin"));
		assert(chmod(bin_path, bin == READABLE ? 0600 : 0) == 0);
	}
	if (vendor_has)
		put(vendor, suffix, text(1, "vendor"));

	snprintf(fail_path, sizeof(fail_path),
		 "%s/contexts/files/file_contexts%s%s", admin, suffix,
		 lookup == ADMIN_BIN ? ".bin" : "");
	fail_errno = lookup == NONE ? 0 : error;
	fail_all = lookup == ALL;
	hits = 0;
	errno = 0;
	rc = selinux_policy_resolve(path, ".bin", out, sizeof(out));
	fail_errno = 0;

	if (lookup == ADMIN)
		assert(hits == 1);
	if (file == READABLE || bin == READABLE)
		assert(rc == 0 && !strcmp(out, path));
	else if (vendor_has)
		assert(rc == 0 && !strcmp(out, other));
	else if (file == UNREADABLE || bin == UNREADABLE)
		assert(rc == -1 && errno == EACCES && !strcmp(out, path));
	else
		assert(rc == -1 && errno == ENOENT && !strcmp(out, path));

	assert(unlink(bin_path) == 0 || errno == ENOENT);
	root_dir(admin, false);
	root_dir(vendor, false);
	assert(rmdir(tmp) == 0);
}

/*
 * Have the kernel refuse every faccessat2(2) of this process with @error,
 * as the seccomp filters of some container runtimes do for a system call
 * that they do not know. Returns -1 if that cannot be done here.
 */
static int refuse_faccessat2(int error)
{
#ifdef __NR_faccessat2
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_faccessat2, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | error),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = {
		.len = sizeof(filter) / sizeof(filter[0]),
		.filter = filter,
	};

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
	    prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog))
		return -1;
	/* The C library may check the access in another way. */
	if (__real_faccessat(AT_FDCWD, "/", R_OK, AT_EACCESS) == 0 ||
	    errno != error)
		return -1;
	return 0;
#else
	(void)error;
	return -1;
#endif
}

/*
 * Every input in one root or in both, and next to a compiled form, with
 * such a filter: as without it. Returns the number of cases, 0 if the
 * filter cannot be installed.
 */
static unsigned int filtered(int error)
{
	int status;
	pid_t pid;

	fflush(stdout);
	pid = fork();
	assert(pid >= 0);
	if (!pid) {
		if (refuse_faccessat2(error))
			_exit(77);
		for (size_t input = 0; input < INPUTS; input++) {
			run(input, VENDOR_ONLY, NONE, 0);
			run(input, BOTH, NONE, 0);
			if (input < 3) {
				siblings(input, false, NONE, 0);
				siblings(input, true, NONE, 0);
			}
		}
		_exit(0);
	}
	assert(waitpid(pid, &status, 0) == pid);
	if (WIFEXITED(status) && WEXITSTATUS(status) == 77) {
		printf("No seccomp filter for faccessat2 here, skipped.\n");
		return 0;
	}
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	return 2 * INPUTS + 2 * 3;
}

int main(int argc, char **argv)
{
	const int errnos[] = { EIO, ELOOP, ENFILE, ENOTDIR, ENAMETOOLONG };
	const int refusals[] = { EACCES, EPERM };
	const enum lookup lookups[] = { ADMIN, ADMIN_BIN, ALL };
	/* A file without permissions can be read by root. */
	const enum file last = geteuid() ? UNREADABLE : READABLE;
	unsigned int cases = 0;

	assert(argc == 2);
	compiler = argv[1];
	(void)selinux_policy_root();
	selinux_set_callback(SELINUX_CB_LOG, (union selinux_callback){
						     .func_log = log_callback,
					     });

	for (size_t input = 0; input < INPUTS; input++) {
		run(input, VENDOR_ONLY, NONE, 0);
		run(input, BOTH, NONE, 0);
		cases += 2;
		for (size_t e = 0; e < sizeof(errnos) / sizeof(errnos[0]); e++)
			cases += one_lookup(input, errnos[e]);
		for (size_t e = 0; e < 2; e++) {
			cases += one_lookup(input, refusals[e]);
			/* Every check is refused, e.g. by a seccomp filter. */
			run(input, VENDOR_ONLY, ALL, refusals[e]);
			run(input, BOTH, ALL, refusals[e]);
			cases += 2;
		}
		if (input >= 3)
			continue;
		/* The file and its compiled form, either one the newer. */
		siblings(input, false, NONE, 0);
		siblings(input, true, NONE, 0);
		cases += 2;
		for (size_t e = 0; e < 2; e++) {
			for (size_t l = 0; l < 3; l++) {
				siblings(input, false, lookups[l], refusals[e]);
				siblings(input, true, lookups[l], refusals[e]);
				cases += 2;
			}
		}
		blamed(input, true);
		cases++;
		/* A file without permissions can be read by root. */
		if (geteuid()) {
			blamed(input, false);
			cases++;
		}
	}
	cases += filtered(EPERM);
	cases += filtered(EACCES);

	for (int file = ABSENT; file <= (int)last; file++) {
		for (int bin = ABSENT; bin <= (int)last; bin++) {
			resolve(file, bin, false, NONE, 0);
			resolve(file, bin, true, NONE, 0);
			cases += 2;
			for (size_t e = 0; e < 2; e++) {
				for (size_t l = 0; l < 3; l++) {
					resolve(file, bin, false, lookups[l],
						refusals[e]);
					resolve(file, bin, true, lookups[l],
						refusals[e]);
					cases += 2;
				}
			}
		}
	}

	printf("Default input lookup errors: %u cases passed.\n", cases);
	return 0;
}
