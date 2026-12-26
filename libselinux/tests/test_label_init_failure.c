/* SPDX-License-Identifier: CC0-1.0 */
/*
 * The Android, media and X backends go over their specification file twice:
 * the first pass only counts the entries, and the array they are stored in
 * is allocated once that pass is done. When something goes wrong between
 * the counting and the allocation, selabel_open() must return NULL with
 * errno set.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/selinux.h>

#define NSPEC 5

static char path[256];
static bool fail_array;
static unsigned int faults, cases;

void *__real_calloc(size_t n, size_t size);
void *__wrap_calloc(size_t n, size_t size);
void *__wrap_calloc(size_t n, size_t size)
{
	/* Only the specification array is requested with NSPEC members. */
	if (fail_array && n == NSPEC) {
		faults++;
		errno = ENOMEM;
		return NULL;
	}
	return __real_calloc(n, size);
}

static int quiet_log(int type, const char *fmt, ...)
{
	(void)type;
	(void)fmt;
	return 0;
}

/* Create the file with count valid entries and text appended to them. */
static void write_specs(const char *prefix, unsigned int count,
			const char *text)
{
	FILE *fp = fopen(path, "we");
	unsigned int i;

	assert(fp);
	for (i = 0; i < count; i++)
		assert(fprintf(fp, "%skey%u system_u:object_r:test_t:s0\n",
			       prefix, i) > 0);
	assert(fputs(text, fp) >= 0 && fclose(fp) == 0);
}

static struct selabel_handle *open_specs(unsigned int backend)
{
	struct selinux_opt opt = { SELABEL_OPT_PATH, path };

	cases++;
	errno = 0;
	return selabel_open(backend, &opt, 1);
}

/* One valid entry has been counted when the backend rejects the line. */
static void check_rejected(unsigned int backend, const char *line)
{
	write_specs("", 1, line);
	assert(!open_specs(backend) && errno == EINVAL);
}

/* NSPEC entries have been counted when the array cannot be allocated. */
static void check_array_oom(unsigned int backend, const char *prefix)
{
	struct selabel_handle *handle;

	write_specs(prefix, NSPEC, "");
	faults = 0;
	fail_array = true;
	handle = open_specs(backend);
	fail_array = false;
	assert(!handle && errno == ENOMEM && faults == 1);

	/* With memory available the very same file has to load. */
	handle = open_specs(backend);
	assert(handle);
	selabel_close(handle);
}

int main(void)
{
	char dir[] = "/tmp/selinux-label-init-failure-XXXXXX";
	union selinux_callback cb = { .func_log = quiet_log };
	unsigned int backend;

	selinux_set_callback(SELINUX_CB_LOG, cb);
	assert(mkdtemp(dir));
	snprintf(path, sizeof(path), "%s/contexts", dir);

	for (backend = SELABEL_CTX_ANDROID_PROP;
	     backend <= SELABEL_CTX_ANDROID_SERVICE; backend++) {
		/* an entry that lacks its context */
		check_rejected(backend, "key\n");
		/* an entry whose key is not UTF-8 */
		check_rejected(backend, "\xff system_u:object_r:test_t:s0\n");
		check_array_oom(backend, "");
	}
	check_array_oom(SELABEL_CTX_MEDIA, "");
	check_array_oom(SELABEL_CTX_X, "property ");

	assert(unlink(path) == 0 && rmdir(dir) == 0);
	printf("label-init-failure: %u cases passed\n", cases);
	return 0;
}
