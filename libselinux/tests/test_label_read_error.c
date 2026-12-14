/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/selinux.h>

/* The read following this line of a specification file fails. */
#define MARKER "# fail after this line\n"
/* More than any stdio buffer, so that the next rule is never buffered. */
#define PADDING (1024 * 1024)

#define GENERIC "system_u:object_r:default_t:s0"
#define SPECIFIC "system_u:object_r:shadow_t:s0"
#define OPTIONAL "system_u:object_r:local_t:s0"

enum fault {
	FAULT_NONE,
	/* read(2) fails: the stream error indicator is set */
	FAULT_READ,
	/* getline(3) cannot allocate: errno is all there is to tell */
	FAULT_ALLOC,
	/* ... with glibc 2.43 and later the error indicator is set as well */
	FAULT_ALLOC_INDICATOR,
};

static enum fault fault;
static bool pending;
static int dir_fd = -1;
static unsigned int faults, errors, warnings;

/* getline(3) is an inline wrapper of __getdelim() in optimized glibc builds. */
ssize_t __real___getdelim(char **line, size_t *n, int delim, FILE *fp);
ssize_t __wrap___getdelim(char **line, size_t *n, int delim, FILE *fp);
ssize_t __wrap_getline(char **line, size_t *n, FILE *fp);

static ssize_t next_line(char **line, size_t *n, int delim, FILE *fp)
{
	ssize_t rc;

	if (pending) {
		pending = false;
		if (fault == FAULT_ALLOC_INDICATOR) {
			/* Get it set by a read that fails. */
			assert(dup2(dir_fd, fileno(fp)) == fileno(fp));
			while (__real___getdelim(line, n, delim, fp) > 0)
				;
			assert(ferror(fp));
		}
		faults++;
		errno = ENOMEM;
		return -1;
	}

	rc = __real___getdelim(line, n, delim, fp);
	if (fault != FAULT_NONE && rc > 0 && !strcmp(*line, MARKER)) {
		if (fault != FAULT_READ) {
			pending = true;
		} else {
			/* Reads from a directory fail with EISDIR. */
			assert(dup2(dir_fd, fileno(fp)) == fileno(fp));
			faults++;
		}
	}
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

static int __attribute__((format(printf, 2, 3)))
log_callback(int type, const char *fmt, ...)
{
	(void)fmt;
	if (type == SELINUX_ERROR)
		errors++;
	else if (type == SELINUX_WARNING)
		warnings++;
	/* A callback may change errno. */
	errno = EBADF;
	return 0;
}

/*
 * A generic rule, optionally the failure point, and a more specific rule that
 * is only reached by reading the file to its end.
 */
static void write_specs(const char *path, const char *early,
			const char *specific, bool marker, bool newline)
{
	FILE *fp = fopen(path, "we");

	assert(fp);
	assert(fprintf(fp, "%s\n", early) > 0);
	if (marker)
		assert(fputs(MARKER, fp) >= 0);
	for (size_t len = 0; len < PADDING; len += 64)
		assert(fprintf(fp, "#%062d\n", 0) == 64);
	assert(fprintf(fp, "/etc/shadow\t%s%s", specific, newline ? "\n" : "") >
	       0);
	assert(fclose(fp) == 0);
}

static void check_lookup(struct selabel_handle *handle, const char *path,
			 const char *expected)
{
	char *context = NULL;

	assert(selabel_lookup_raw(handle, &context, path, S_IFREG) == 0);
	assert(!strcmp(context, expected));
	free(context);
}

/* The file that cannot be read */
enum input {
	MAIN,
	LOCAL, /* the optional .local file */
	HOMEDIRS, /* the optional .homedirs file */
	EXPLICIT, /* the .local file, given as another specification file */
	INPUTS
};

static void run_case(enum fault mode, enum input input, bool newline)
{
	char dir[] = "/tmp/label-read-error-XXXXXX";
	char fc[64], other[80];
	struct selinux_opt opts[] = {
		{ SELABEL_OPT_PATH, fc },
		{ SELABEL_OPT_PATH, input == EXPLICIT ? other : NULL },
	};
	struct selabel_handle *handle;
	/* An optional file that cannot be read is ignored, as a whole. */
	const bool ignored = mode == FAULT_READ &&
			     (input == LOCAL || input == HOMEDIRS);
	int error;

	assert(mkdtemp(dir));
	assert(snprintf(fc, sizeof(fc), "%s/file_contexts", dir) > 0);
	assert(snprintf(other, sizeof(other), "%s.%s", fc,
			input == HOMEDIRS ? "homedirs" : "local") > 0);
	write_specs(fc, "/.*\t" GENERIC, SPECIFIC,
		    mode != FAULT_NONE && input == MAIN, newline);
	if (input != MAIN)
		write_specs(other, "/early\t" OPTIONAL, OPTIONAL,
			    mode != FAULT_NONE, newline);
	dir_fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	assert(dir_fd >= 0);

	fault = mode;
	faults = errors = warnings = 0;
	errno = 0;
	handle = selabel_open(SELABEL_CTX_FILE, opts, 2);
	error = errno;
	fault = FAULT_NONE;
	assert(!pending);

	if (mode == FAULT_NONE) {
		assert(handle && faults == 0 && errors == 0 && warnings == 0);
	} else {
		assert(faults > 0 && errors > 0);
		if (ignored) {
			assert(handle && warnings == 1);
			check_lookup(handle, "/early", GENERIC);
			check_lookup(handle, "/etc/shadow", SPECIFIC);
			selabel_close(handle);
		} else {
			/* A partially read file must not be used. */
			assert(handle == NULL);
			assert(error == (mode == FAULT_READ ? EIO : ENOMEM));
		}

		/* The same files load once they can be read. */
		handle = selabel_open(SELABEL_CTX_FILE, opts, 2);
		assert(handle);
	}
	check_lookup(handle, "/early", input == MAIN ? GENERIC : OPTIONAL);
	check_lookup(handle, "/etc/shadow",
		     input == MAIN ? SPECIFIC : OPTIONAL);
	selabel_close(handle);

	assert(close(dir_fd) == 0);
	assert(unlink(other) == 0 || input == MAIN);
	assert(unlink(fc) == 0 && rmdir(dir) == 0);
}

/* The .bin is used instead of a newer text file that cannot be read. */
static void run_fallback(const char *compiler, enum fault mode)
{
	char dir[] = "/tmp/label-read-error-XXXXXX";
	char fc[64], bin[80];
	const struct timespec newer[] = { { 2000000000, 0 },
					  { 2000000000, 0 } };
	struct selinux_opt opts[] = { { SELABEL_OPT_PATH, fc } };
	struct selabel_handle *handle;
	int status;
	pid_t pid;

	assert(mkdtemp(dir));
	assert(snprintf(fc, sizeof(fc), "%s/file_contexts", dir) > 0);
	assert(snprintf(bin, sizeof(bin), "%s.bin", fc) > 0);
	write_specs(fc, "/.*\t" GENERIC, SPECIFIC, false, true);
	pid = fork();
	assert(pid >= 0);
	if (!pid) {
		execl(compiler, compiler, fc, (char *)NULL);
		_exit(127);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	write_specs(fc, "/early\t" OPTIONAL, OPTIONAL, true, true);
	assert(utimensat(AT_FDCWD, fc, newer, 0) == 0);
	dir_fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	assert(dir_fd >= 0);

	fault = mode;
	faults = errors = 0;
	handle = selabel_open(SELABEL_CTX_FILE, opts, 1);
	fault = FAULT_NONE;
	assert(handle && faults == 1 && errors == 1);
	check_lookup(handle, "/early", GENERIC);
	check_lookup(handle, "/etc/shadow", SPECIFIC);
	selabel_close(handle);

	assert(close(dir_fd) == 0);
	assert(unlink(bin) == 0 && unlink(fc) == 0 && rmdir(dir) == 0);
}

/* The compiler must not write a .bin for a file that it cannot read. */
static void run_compiler(const char *compiler)
{
	char dir[] = "/tmp/label-read-error-XXXXXX";
	char bin[64];
	int status;
	pid_t pid;

	assert(mkdtemp(dir));
	assert(snprintf(bin, sizeof(bin), "%s.bin", dir) > 0);
	pid = fork();
	assert(pid >= 0);
	if (!pid) {
		/* A directory can be opened, but reading it fails. */
		execl(compiler, compiler, dir, (char *)NULL);
		_exit(127);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) != 0 &&
	       WEXITSTATUS(status) != 127);
	assert(access(bin, F_OK) < 0 && errno == ENOENT);
	assert(rmdir(dir) == 0);
}

int main(int argc, char **argv)
{
	union selinux_callback cb = { .func_log = log_callback };
	unsigned int cases = 0;

	assert(argc == 2);
	selinux_set_callback(SELINUX_CB_LOG, cb);

	for (unsigned int newline = 0; newline < 2; newline++) {
		for (unsigned int input = 0; input < INPUTS; input++) {
			run_case(FAULT_NONE, input, newline);
			run_case(FAULT_READ, input, newline);
			run_case(FAULT_ALLOC, input, newline);
			run_case(FAULT_ALLOC_INDICATOR, input, newline);
			cases += 4;
		}
	}
	run_fallback(argv[1], FAULT_READ);
	run_fallback(argv[1], FAULT_ALLOC);
	run_fallback(argv[1], FAULT_ALLOC_INDICATOR);
	run_compiler(argv[1]);
	cases += 4;

	printf("Label read error: %u cases passed.\n", cases);
	return 0;
}
