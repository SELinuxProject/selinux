/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <ftw.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <semanage/semanage.h>

static char root[] = "/tmp/semanage-ro-cil-cache-XXXXXX";

#define MODULES "/targeted/active/modules"
#define MODULE MODULES "/100/vmod"

/* Prefix @path with the temporary root of this test. */
static const char *in_root(const char *path)
{
	static char buf[PATH_MAX];

	assert(snprintf(buf, sizeof(buf), "%s%s", root, path) <
	       (int)sizeof(buf));
	return buf;
}

static void make_dirs(const char *path)
{
	char buf[PATH_MAX], *p;

	strcpy(buf, in_root(path));
	for (p = buf + strlen(root) + 1; (p = strchr(p, '/')); p++) {
		*p = '\0';
		assert(mkdir(buf, 0700) == 0 || access(buf, F_OK) == 0);
		*p = '/';
	}
	assert(mkdir(buf, 0700) == 0 || access(buf, F_OK) == 0);
}

static void write_file(const char *path, const char *text)
{
	FILE *fp = fopen(in_root(path), "w");

	assert(fp);
	assert(fputs(text, fp) >= 0);
	assert(fclose(fp) == 0);
}

static void remove_file(const char *path)
{
	assert(unlink(in_root(path)) == 0);
}

/*
 * True when extracting the CIL of vmod yields exactly @text or, with a
 * NULL @text, when the extraction fails.
 */
static bool has_cil(semanage_handle_t *sh, const char *text)
{
	semanage_module_key_t *modkey = NULL;
	semanage_module_info_t *modinfo = NULL;
	void *data = NULL;
	size_t len = 0;
	bool match;

	assert(!semanage_module_key_create(sh, &modkey));
	assert(!semanage_module_key_set_name(sh, modkey, "vmod"));
	assert(!semanage_module_key_set_priority(sh, modkey, 100));
	if (semanage_module_extract(sh, modkey, 1, &data, &len, &modinfo)) {
		match = !text;
	} else {
		match = text && len == strlen(text) && !memcmp(data, text, len);
		assert(munmap(data, len) == 0);
		semanage_module_info_destroy(sh, modinfo);
		free(modinfo);
	}
	semanage_module_key_destroy(sh, modkey);
	free(modkey);
	return match;
}

static int remove_entry(const char *path,
			__attribute__((unused)) const struct stat *sb,
			__attribute__((unused)) int type,
			__attribute__((unused)) struct FTW *ftw)
{
	return remove(path);
}

int main(void)
{
	semanage_handle_t *sh;

	assert(mkdtemp(root));
	make_dirs("/etc/selinux");
	write_file("/etc/selinux/semanage.conf",
		   "ro-store-root = /first:/second\n");
	make_dirs("/writable" MODULES);

	/*
	 * vmod was an HLL module of /second when a commit on /first compiled
	 * it and kept the result there. Since then /second ships vmod as a
	 * CIL module.
	 */
	make_dirs("/first" MODULE);
	write_file("/first" MODULE "/cil", "cache");
	make_dirs("/second" MODULE);
	write_file("/second" MODULE "/cil", "second");
	write_file("/second" MODULE "/lang_ext", "cil");

	assert(semanage_set_root(root) == 0);
	sh = semanage_handle_create();
	assert(sh);
	semanage_msg_set_callback(sh, NULL, NULL);
	semanage_set_store_root(sh, "/writable");
	semanage_select_store(sh, "targeted", SEMANAGE_CON_DIRECT);
	assert(semanage_connect(sh) >= 0);

	/* A cache in /first, or in /writable too, does not hide the module. */
	assert(has_cil(sh, "second"));
	make_dirs("/writable" MODULE);
	write_file("/writable" MODULE "/cil", "cache");
	assert(has_cil(sh, "second"));

	/* A module that lost its CIL is not read from a cache instead. */
	remove_file("/second" MODULE "/cil");
	assert(has_cil(sh, NULL));
	write_file("/second" MODULE "/cil", "second");

	/* Inside a transaction the answer is the same. */
	assert(semanage_begin_transaction(sh) >= 0);
	assert(has_cil(sh, "second"));
	assert(semanage_disconnect(sh) >= 0);
	assert(semanage_connect(sh) >= 0);

	/* A real module in the first root keeps its precedence. */
	write_file("/first" MODULE "/lang_ext", "cil");
	write_file("/first" MODULE "/cil", "first");
	assert(has_cil(sh, "first"));

	/* So does one in the writable root. */
	write_file("/writable" MODULE "/lang_ext", "cil");
	write_file("/writable" MODULE "/cil", "writable");
	assert(has_cil(sh, "writable"));

	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("CIL cache in a read-only store root: passed.\n");
	return 0;
}
