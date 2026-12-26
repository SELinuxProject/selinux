/* SPDX-License-Identifier: CC0-1.0 */
/*
 * A handle from selabel_open() on the db, x or media backend has to carry
 * every entry of the specification file; if it cannot, the open has to
 * fail. Every allocation and every read of an open is made to fail, one
 * per attempt, to see that it does.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <selinux/label.h>

#define EXACT "system_u:object_r:exact_t:s0"
#define WILD "system_u:object_r:wild_t:s0"

/* Counts intercepted calls down; the one reaching zero fails. Zero: off. */
static unsigned int countdown;
static bool injected;

static bool inject(void)
{
	if (!countdown || --countdown)
		return false;
	injected = true;
	errno = ENOMEM;
	return true;
}

void *__real_malloc(size_t size);
void *__wrap_malloc(size_t size);
void *__wrap_malloc(size_t size)
{
	return inject() ? NULL : __real_malloc(size);
}

void *__real_calloc(size_t nmemb, size_t size);
void *__wrap_calloc(size_t nmemb, size_t size);
void *__wrap_calloc(size_t nmemb, size_t size)
{
	return inject() ? NULL : __real_calloc(nmemb, size);
}

char *__real_strdup(const char *str);
char *__wrap_strdup(const char *str);
char *__wrap_strdup(const char *str)
{
	return inject() ? NULL : __real_strdup(str);
}

/*
 * Running out of memory, getline(3) returns -1 before the end of the file.
 * Once the end is reached no line is left that would need a buffer, so
 * nothing is failed there.
 */
ssize_t __wrap___getdelim(char **line, size_t *size, int delim, FILE *fp);
ssize_t __wrap___getdelim(char **line, size_t *size, int delim, FILE *fp)
{
	if (!feof(fp) && inject())
		return -1;
	return getdelim(line, size, delim, fp);
}

ssize_t __wrap_getline(char **line, size_t *size, FILE *fp);
ssize_t __wrap_getline(char **line, size_t *size, FILE *fp)
{
	return __wrap___getdelim(line, size, '\n', fp);
}

/*
 * What %ms allocates is allocated inside the C library, out of reach of
 * --wrap=malloc. A parser that uses it is tested by failing the whole call.
 */
#define FAILING_SSCANF(name)                               \
	int name(const char *str, const char *format, ...) \
		__attribute__((format(scanf, 2, 3)));      \
	int name(const char *str, const char *format, ...) \
	{                                                  \
		va_list ap;                                \
		int items = EOF;                           \
		va_start(ap, format);                      \
		if (!inject())                             \
			items = vsscanf(str, format, ap);  \
		va_end(ap);                                \
		return items;                              \
	}
FAILING_SSCANF(__wrap_sscanf)
FAILING_SSCANF(__wrap___isoc99_sscanf)
FAILING_SSCANF(__wrap___isoc23_sscanf)

static int __attribute__((format(printf, 2, 3)))
discard_log(int type __attribute__((unused)),
	    const char *fmt __attribute__((unused)), ...)
{
	return 0;
}

static void expect(struct selabel_handle *hnd, int type, const char *key,
		   const char *context)
{
	char *found = NULL;

	assert(selabel_lookup_raw(hnd, &found, key, type) == 0);
	assert(strcmp(found, context) == 0);
	free(found);
}

/* All the entries were loaded, and the lines to skip were skipped. */
static void expect_all(struct selabel_handle *hnd, unsigned int backend,
		       int type)
{
	assert(hnd);
	expect(hnd, type, "plain", EXACT);
	expect(hnd, type, "spaced", EXACT);
	expect(hnd, type, "caf\xe9", EXACT);
	expect(hnd, type, "remark", EXACT);
	/* Too few fields: not an entry. */
	expect(hnd, type, "short", WILD);
	/* Too many: not an entry for db, the other two ignore the rest. */
	expect(hnd, type, "long", backend == SELABEL_CTX_DB ? WILD : EXACT);
	expect(hnd, type, "unlisted", WILD);
	selabel_close(hnd);
}

static unsigned int run(unsigned int backend, const char *class, int type,
			const char *ending)
{
	char path[] = "/tmp/selinux-label-parse-oom-XXXXXX";
	const struct selinux_opt options[] = {
		{ .type = SELABEL_OPT_PATH, .value = path },
	};
	struct selabel_handle *hnd;
	unsigned int nth;
	int fd = mkstemp(path);
	FILE *fp;

	assert(fd >= 0);
	fp = fdopen(fd, "w");
	assert(fp);
	fprintf(fp, "# header\n\n \t \n");
	fprintf(fp, "%s plain %s\n", class, EXACT);
	fprintf(fp, "%s short\n", class);
	fprintf(fp, " %s\t \tspaced\v\f%s \r\n", class, EXACT);
	fprintf(fp, "%s caf\xe9 %s\n", class, EXACT);
	fprintf(fp, "%s long %s surplus\n", class, EXACT);
	fprintf(fp, "%s remark %s # with a comment\n", class, EXACT);
	fprintf(fp, "%s * %s%s", class, WILD, ending);
	assert(fclose(fp) == 0);

	hnd = selabel_open(backend, options, 1);
	if (!hnd && errno == ENOTSUP) {
		/* This build has no such backend. */
		assert(unlink(path) == 0);
		return 0;
	}
	expect_all(hnd, backend, type);

	/* Fail the 1st call, the 2nd, ... until an open has none left. */
	for (nth = 1;; nth++) {
		injected = false;
		countdown = nth;
		hnd = selabel_open(backend, options, 1);
		countdown = 0;
		if (!injected)
			break;
		assert(!hnd);
	}
	expect_all(hnd, backend, type);
	assert(unlink(path) == 0);

	/* Of the file's 10 lines, at least, every read was intercepted. */
	assert(nth > 10);
	return nth - 1;
}

int main(void)
{
	/* A final newline, none, lines after the last entry, a stray word. */
	const char *endings[] = { "\n", "", "\n# footer\n\n", "\nstray" };
	union selinux_callback cb = { .func_log = discard_log };
	unsigned int failures = 0;

	selinux_set_callback(SELINUX_CB_LOG, cb);
	for (size_t i = 0; i < sizeof(endings) / sizeof(endings[0]); i++) {
		failures += run(SELABEL_CTX_DB, "db_table", SELABEL_DB_TABLE,
				endings[i]);
		failures += run(SELABEL_CTX_X, "property", SELABEL_X_PROP,
				endings[i]);
		failures += run(SELABEL_CTX_MEDIA, "", 0, endings[i]);
	}
	printf("Label parse OOM: %u failed opens checked.\n", failures);
	return 0;
}
