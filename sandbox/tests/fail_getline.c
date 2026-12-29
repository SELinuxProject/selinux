/*
 * Preloaded into seunshare by test_seunshare_proc.py: getline() has no
 * memory for the first line of /proc/self/mountinfo when that is opened for
 * the time that FAIL_GETLINE names. As with glibc 2.35, the stream has
 * neither its error nor its end-of-file indicator set then.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

static FILE *failing;
static int opened;

FILE *fopen(const char *path, const char *mode)
{
	FILE *(*real)(const char *, const char *) =
		(FILE * (*)(const char *, const char *))
			dlsym(RTLD_NEXT, "fopen");
	const char *when = getenv("FAIL_GETLINE");
	FILE *f = real(path, mode);

	if (f && when && !strcmp(path, "/proc/self/mountinfo") &&
	    ++opened == atoi(when))
		failing = f;
	else if (f == failing)
		failing = NULL;
	return f;
}

static ssize_t read_line(char **line, size_t *size, int delim, FILE *f)
{
	ssize_t (*real)(char **, size_t *, int, FILE *) =
		(ssize_t (*)(char **, size_t *, int, FILE *))dlsym(RTLD_NEXT,
								   "getdelim");

	if (f == failing) {
		errno = ENOMEM;
		return -1;
	}
	return real(line, size, delim, f);
}

ssize_t getline(char **line, size_t *size, FILE *f)
{
	return read_line(line, size, '\n', f);
}

/* What getline() is with the headers of glibc, when it is optimized. */
ssize_t __getdelim(char **line, size_t *size, int delim, FILE *f);
ssize_t __getdelim(char **line, size_t *size, int delim, FILE *f)
{
	return read_line(line, size, delim, f);
}
