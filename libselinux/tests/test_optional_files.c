/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/selinux.h>

/*
 * The .homedirs, .local, .subs and .subs_dist files that selabel_open()
 * looks for by itself are optional, but only one that does not exist is left
 * out.  Any failure to look up, open, read or map one of them is an error,
 * also if the caller is not permitted to (EACCES): a relabel must not go on
 * without the entries of a file that exists.  A malformed or invalid entry in
 * one of them is an error as well.  So an optional file fails like a file
 * given with SELABEL_OPT_PATH, except when it is missing.
 *
 * With SELABEL_OPT_DIGEST, which the default handle of selinux_restorecon()
 * sets, each file is read a second time, which can fail after it was parsed.
 */

#define BASE "system_u:object_r:base_t:s0"
#define LOCAL "system_u:object_r:local_t:s0"
#define INVALID "system_u:object_r:invalid_t:s0"

static int mmap_error;
static unsigned int faults, warnings, errors;
static char last_error[512];
static const char *compiler;

void *__real_mmap(void *addr, size_t len, int prot, int flags, int fd,
		  off_t offset);
void *__wrap_mmap(void *addr, size_t len, int prot, int flags, int fd,
		  off_t offset);
void *__wrap_mmap64(void *addr, size_t len, int prot, int flags, int fd,
		    off_t offset);

void *__wrap_mmap(void *addr, size_t len, int prot, int flags, int fd,
		  off_t offset)
{
	if (mmap_error) {
		faults++;
		errno = mmap_error;
		return MAP_FAILED;
	}
	return __real_mmap(addr, len, prot, flags, fd, offset);
}

void *__wrap_mmap64(void *addr, size_t len, int prot, int flags, int fd,
		    off_t offset)
{
	return __wrap_mmap(addr, len, prot, flags, fd, offset);
}

static const char *open_path;
static int open_error;

FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode);
FILE *__wrap_fopen64(const char *path, const char *mode);

FILE *__wrap_fopen(const char *path, const char *mode)
{
	if (open_error && !strcmp(path, open_path)) {
		faults++;
		errno = open_error;
		return NULL;
	}
	return __real_fopen(path, mode);
}

FILE *__wrap_fopen64(const char *path, const char *mode)
{
	return __wrap_fopen(path, mode);
}

static enum { REREAD_OK, REREAD_FAILS, REREAD_SHORT } reread;
static const char *reread_path;
static size_t oom_size;
static bool overflow;

size_t __real_fread(void *ptr, size_t size, size_t n, FILE *fp);
size_t __wrap_fread(void *ptr, size_t size, size_t n, FILE *fp);
size_t __wrap___fread_chk(void *ptr, size_t len, size_t size, size_t n,
			  FILE *fp);
void *__real_realloc(void *ptr, size_t size);
void *__wrap_realloc(void *ptr, size_t size);

/* Only digest_add_specfile() reads items of one byte. */
size_t __wrap_fread(void *ptr, size_t size, size_t n, FILE *fp)
{
	struct stat file, stream;
	int fd;

	if (reread != REREAD_OK && size == 1 && stat(reread_path, &file) == 0 &&
	    fstat(fileno(fp), &stream) == 0 && file.st_dev == stream.st_dev &&
	    file.st_ino == stream.st_ino) {
		faults++;
		__fpurge(fp);
		if (reread == REREAD_SHORT) {
			/* End of file is not an error, and sets no errno. */
			assert(fseek(fp, 0, SEEK_END) == 0);
			errno = 0;
		} else {
			fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
			assert(fd >= 0 && dup2(fd, fileno(fp)) >= 0);
			assert(close(fd) == 0);
		}
	}
	return __real_fread(ptr, size, n, fp);
}

size_t __wrap___fread_chk(void *ptr, size_t len, size_t size, size_t n,
			  FILE *fp)
{
	(void)len;
	return __wrap_fread(ptr, size, n, fp);
}

struct selabel_digest;
int __real_digest_add_specfile(struct selabel_digest *digest, FILE *fp,
			       const char *from_addr, size_t buf_len,
			       const char *path);
int __wrap_digest_add_specfile(struct selabel_digest *digest, FILE *fp,
			       const char *from_addr, size_t buf_len,
			       const char *path);

int __wrap_digest_add_specfile(struct selabel_digest *digest, FILE *fp,
			       const char *from_addr, size_t buf_len,
			       const char *path)
{
	if (overflow && !strcmp(path, reread_path)) {
		faults++;
		errno = EOVERFLOW;
		return -1;
	}
	return __real_digest_add_specfile(digest, fp, from_addr, buf_len, path);
}

void *__wrap_realloc(void *ptr, size_t size)
{
	if (oom_size && size == oom_size) {
		faults++;
		errno = ENOMEM;
		return NULL;
	}
	return __real_realloc(ptr, size);
}

static const char *stat_path;
static int stat_error;

/* stat(2) may be redirected, depending on the size of off_t and time_t. */
#define WRAP_STAT(name)                                       \
	int __real_##name(const char *path, struct stat *sb); \
	int __wrap_##name(const char *path, struct stat *sb); \
	int __wrap_##name(const char *path, struct stat *sb)  \
	{                                                     \
		if (stat_error && !strcmp(path, stat_path)) { \
			faults++;                             \
			errno = stat_error;                   \
			return -1;                            \
		}                                             \
		return __real_##name(path, sb);               \
	}
WRAP_STAT(stat)
#ifdef __GLIBC__
WRAP_STAT(stat64)
#if defined(__USE_TIME64_REDIRECTS) ||                        \
	(defined(__USE_TIME_BITS64) && defined(__TIMESIZE) && \
	 __TIMESIZE == 32)
WRAP_STAT(__stat64_time64)
#endif
#endif

static int validate(char **context)
{
	if (strcmp(*context, INVALID) != 0)
		return 0;
	errno = EINVAL;
	return -1;
}

static int __attribute__((format(printf, 2, 3)))
log_callback(int type, const char *fmt, ...)
{
	va_list ap;

	if (type == SELINUX_WARNING)
		warnings++;
	if (type == SELINUX_ERROR) {
		errors++;
		va_start(ap, fmt);
		vsnprintf(last_error, sizeof(last_error), fmt, ap);
		va_end(ap);
	}
	return 0;
}

static void put(const char *path, const char *text)
{
	FILE *fp = fopen(path, "we");

	assert(fp && fputs(text, fp) >= 0 && fclose(fp) == 0);
}

/* Replace path by path.bin. */
static void compile(const char *path)
{
	pid_t pid = fork();
	int status;

	assert(pid >= 0);
	if (!pid) {
		execl(compiler, compiler, path, (char *)NULL);
		_exit(127);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	assert(unlink(path) == 0);
}

enum problem {
	NONE,
	MISSING, /* there is no such file */
	MODE, /* no permission to open the file */
	OPEN, /* the file cannot be opened for another reason */
	STAT, /* the file cannot be looked up */
	STAT_DENIED, /* ... because that is not permitted */
	STAT_OOM, /* ... because memory ran out */
	STAT_BIN, /* ... but there is a .bin */
	MAP, /* no permission to map a .bin */
	MAP_ERROR, /* a .bin that cannot be mapped for another reason */
	MAP_OOM, /* ... because memory ran out */
	DAMAGED, /* a .bin that is cut off, without a text file */
	EMPTY, /* ... that is cut off at its start */
	EMPTY_NEWER, /* ... next to an older text file */
	EMPTY_OLDER, /* ... next to a newer text file that is malformed */
	BIN_MODE, /* no permission to open a .bin, without a text file */
	BIN_LOOP, /* a .bin that is a link to itself, without a text file */
	MALFORMED,
	BAD_CONTEXT,
	REREAD, /* a read error when the file is read for the digest */
	REREAD_TRUNCATED, /* ... or it has become shorter */
	REREAD_OOM, /* ... or there is no memory for that */
	REREAD_OVERFLOW, /* ... or there is too much to digest */
};

/*
 * Open fc, with a problem in the file fc.suffix. That file is given with
 * SELABEL_OPT_PATH as well if explicit.
 */
static void run_case(const char *suffix, enum problem problem, bool explicit,
		     bool validating, int expected_errno)
{
	char dir[] = "/tmp/optional-files-XXXXXX";
	char fc[64], file[96], bin[112];
	const char *const base = "/probe\t" BASE "\n/other\t" LOCAL "\n";
	const bool subs = !strncmp(suffix, "subs", 4);
	const bool digest = problem >= REREAD;
	struct selinux_opt opts[] = {
		{ SELABEL_OPT_PATH, fc },
		{ SELABEL_OPT_PATH, explicit ? file : NULL },
		{ SELABEL_OPT_VALIDATE, validating ? "1" : NULL },
		{ SELABEL_OPT_DIGEST, digest ? "1" : NULL },
	};
	struct selabel_handle *handle;
	char *context = NULL;
	const char *text, *blamed = file;

	assert(mkdtemp(dir));
	assert(snprintf(fc, sizeof(fc), "%s/fc", dir) > 0);
	assert(snprintf(file, sizeof(file), "%s.%s", fc, suffix) > 0);
	assert(snprintf(bin, sizeof(bin), "%s.bin", file) > 0);
	put(fc, base);

	if (subs)
		text = problem == MALFORMED ? "/probe /other\n/a*b /c\n" :
					      "/probe /other\n";
	else if (problem == MALFORMED || problem == EMPTY_OLDER)
		text = "/probe\t" LOCAL "\n/malformed\n";
	else if (problem == BAD_CONTEXT)
		text = "/probe\t" LOCAL "\n/x\t" INVALID "\n";
	else
		text = "/probe\t" LOCAL "\n";
	if (problem != MISSING && problem != BIN_LOOP)
		put(file, text);
	if (problem == MODE)
		assert(chmod(file, 0) == 0);
	if (problem == MAP || problem == MAP_ERROR || problem == MAP_OOM) {
		compile(file);
		mmap_error = problem == MAP	  ? EACCES :
			     problem == MAP_ERROR ? ENODEV :
						    ENOMEM;
	}
	if (problem == DAMAGED) {
		struct stat sb;

		compile(file);
		assert(stat(bin, &sb) == 0 && sb.st_size > 16);
		assert(truncate(bin, sb.st_size / 2) == 0);
	}
	if (problem == EMPTY) {
		compile(file);
		assert(truncate(bin, 0) == 0);
	}
	if (problem == BIN_MODE) {
		compile(file);
		assert(chmod(bin, 0) == 0);
	}
	if (problem == BIN_LOOP)
		assert(symlink(bin, bin) == 0);
	/* The file that fails is the .bin, and the last one that is tried. */
	if (problem == MAP || problem == MAP_ERROR || problem == MAP_OOM ||
	    problem == DAMAGED || problem == EMPTY || problem == EMPTY_OLDER ||
	    problem == BIN_MODE || problem == BIN_LOOP)
		blamed = bin;
	if (problem == EMPTY_NEWER || problem == EMPTY_OLDER) {
		const struct timespec times[2] = {
			{ .tv_sec = time(NULL) - 60 },
			{ .tv_sec = time(NULL) - 60 },
		};

		put(bin, "");
		assert(utimensat(AT_FDCWD, problem == EMPTY_NEWER ? file : bin,
				 times, 0) == 0);
	}
	open_path = file;
	if (problem == OPEN)
		open_error = ENFILE;

	if (problem == STAT_BIN)
		compile(file);
	stat_path = file;
	if (problem == STAT || problem == STAT_BIN)
		stat_error = EIO;
	if (problem == STAT_DENIED)
		stat_error = EACCES;
	if (problem == STAT_OOM)
		stat_error = ENOMEM;

	reread_path = file;
	if (problem == REREAD)
		reread = REREAD_FAILS;
	if (problem == REREAD_TRUNCATED)
		reread = REREAD_SHORT;
	/* The substitutions are added to the digest first, the others last. */
	if (problem == REREAD_OOM)
		oom_size = strlen(text) + (subs ? 0 : strlen(base));
	overflow = problem == REREAD_OVERFLOW;

	faults = warnings = errors = 0;
	last_error[0] = '\0';
	errno = 0;
	handle = selabel_open(SELABEL_CTX_FILE, opts, 4);
	assert((!mmap_error && !stat_error && !open_error && !digest) ||
	       faults > 0);
	mmap_error = stat_error = open_error = 0;
	reread = REREAD_OK;
	oom_size = 0;
	overflow = false;
	if (expected_errno) {
		char message[sizeof(last_error)];

		assert(!handle && errno == expected_errno);
		/*
		 * The last message names the file that is to blame and its
		 * error: the .bin and not the text file, or the reverse.
		 */
		snprintf(message, sizeof(message),
			 "%s:  cannot be loaded:  %s\n", blamed,
			 strerror(expected_errno));
		assert(errors > 0 && !strcmp(last_error, message));
	} else {
		assert(handle);
		/* Nothing is said about a file that is left out. */
		assert(warnings == 0 && errors == 0);
		assert(selabel_lookup_raw(handle, &context, "/probe",
					  S_IFREG) == 0);
		assert(!strcmp(context, problem == MISSING ? BASE : LOCAL));
		freecon(context);
		selabel_close(handle);
	}

	assert(unlink(file) == 0 || errno == ENOENT);
	assert(unlink(bin) == 0 || errno == ENOENT);
	assert(unlink(fc) == 0 && rmdir(dir) == 0);
}

int main(int argc, char **argv)
{
	static const char *const suffixes[] = { "homedirs", "local", "subs",
						"subs_dist" };
	unsigned int cases = 0;

	assert(argc == 2);
	compiler = argv[1];
	/* The permission cases need a caller that permissions apply to. */
	if (geteuid() == 0)
		assert(setuid(65534) == 0);
	selinux_set_callback(SELINUX_CB_LOG, (union selinux_callback){
						     .func_log = log_callback,
					     });
	selinux_set_callback(SELINUX_CB_VALIDATE,
			     (union selinux_callback){
				     .func_validate = validate,
			     });

	for (unsigned int v = 0; v < 2; v++) {
		for (unsigned int i = 0; i < 4; i++) {
			run_case(suffixes[i], NONE, false, v, 0);
			run_case(suffixes[i], MISSING, false, v, 0);
			run_case(suffixes[i], MODE, false, v, EACCES);
			run_case(suffixes[i], OPEN, false, v, ENFILE);
			run_case(suffixes[i], MALFORMED, false, v, EINVAL);
			/* The stream then reads a directory. */
			run_case(suffixes[i], REREAD, false, v, EISDIR);
			run_case(suffixes[i], REREAD_OOM, false, v, ENOMEM);
			run_case(suffixes[i], REREAD_TRUNCATED, false, v, EIO);
			run_case(suffixes[i], REREAD_OVERFLOW, false, v,
				 EOVERFLOW);
			cases += 9;
			/* There is no .bin for the substitutions. */
			if (i >= 2)
				continue;
			run_case(suffixes[i], MAP, false, v, EACCES);
			run_case(suffixes[i], MAP_ERROR, false, v, ENODEV);
			run_case(suffixes[i], MAP_OOM, false, v, ENOMEM);
			/* Not ENOENT for the text file that is not there. */
			run_case(suffixes[i], DAMAGED, false, v, EINVAL);
			run_case(suffixes[i], DAMAGED, true, v, EINVAL);
			/*
			 * Nor is a .bin without data a text file without
			 * entries, to be loaded in place of the text file.
			 */
			run_case(suffixes[i], EMPTY, false, v, EINVAL);
			run_case(suffixes[i], EMPTY, true, v, EINVAL);
			run_case(suffixes[i], EMPTY_NEWER, false, v, 0);
			run_case(suffixes[i], EMPTY_NEWER, true, v, 0);
			run_case(suffixes[i], EMPTY_OLDER, false, v, EINVAL);
			run_case(suffixes[i], EMPTY_OLDER, true, v, EINVAL);
			/* A .bin that cannot be used, and no text file. */
			run_case(suffixes[i], BIN_MODE, false, v, EACCES);
			run_case(suffixes[i], BIN_MODE, true, v, EACCES);
			run_case(suffixes[i], BIN_LOOP, false, v, ELOOP);
			run_case(suffixes[i], BIN_LOOP, true, v, ELOOP);
			run_case(suffixes[i], STAT, false, v, EIO);
			run_case(suffixes[i], STAT_DENIED, false, v, EACCES);
			run_case(suffixes[i], STAT_OOM, false, v, ENOMEM);
			run_case(suffixes[i], STAT_BIN, false, v, 0);
			run_case(suffixes[i], STAT, true, v, EIO);
			run_case(suffixes[i], STAT_DENIED, true, v, EACCES);
			run_case(suffixes[i], MODE, true, v, EACCES);
			run_case(suffixes[i], OPEN, true, v, ENFILE);
			run_case(suffixes[i], MAP, true, v, EACCES);
			cases += 24;
		}
	}
	/* Only a handle that validates its entries looks at the contexts. */
	run_case("homedirs", BAD_CONTEXT, false, true, EINVAL);
	run_case("local", BAD_CONTEXT, false, true, EINVAL);
	run_case("local", BAD_CONTEXT, false, false, 0);
	cases += 3;

	printf("Optional label files: %u cases passed.\n", cases);
	return 0;
}
