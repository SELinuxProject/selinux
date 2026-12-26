/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <endian.h>
#include <ftw.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sepol/policydb/module.h>
#include <sepol/policydb/policydb.h>
#include <semanage/semanage.h>

static char root[] = "/tmp/semanage-install-file-XXXXXX";
static semanage_handle_t *sh;
static unsigned cases;

static void quiet(void *arg, semanage_handle_t *handle, const char *fmt, ...)
{
	(void)arg;
	(void)handle;
	(void)fmt;
}

static int remove_entry(const char *path, const struct stat *sb, int type,
			struct FTW *ftw)
{
	(void)sb;
	(void)type;
	(void)ftw;
	return remove(path);
}

static void put32(FILE *fp, uint32_t value)
{
	value = htole32(value);
	assert(fwrite(&value, sizeof(value), 1, fp) == 1);
}

static void put_string(FILE *fp, const char *s)
{
	put32(fp, strlen(s));
	assert(fputs(s, fp) >= 0);
}

/* Only the headers of a policy package are read when it is installed. */
static void write_package(const char *path)
{
	FILE *fp = fopen(path, "w");
	assert(fp);
	put32(fp, SEPOL_MODULE_PACKAGE_MAGIC);
	put32(fp, 1); /* package version */
	put32(fp, 1); /* number of sections */
	put32(fp, 4 * sizeof(uint32_t)); /* offset of the module section */
	put32(fp, POLICYDB_MOD_MAGIC);
	put_string(fp, POLICYDB_MOD_STRING);
	put32(fp, POLICY_MOD);
	put32(fp, MOD_POLICYDB_VERSION_MAX);
	put32(fp, 0); /* config */
	put32(fp, 0); /* symbol tables */
	put32(fp, 0); /* object contexts */
	put_string(fp, "header");
	put_string(fp, "1.0");
	assert(fclose(fp) == 0);
}

static void write_cil(const char *path)
{
	FILE *fp = fopen(path, "w");
	assert(fp);
	assert(fputs("(type header_t)\n", fp) >= 0);
	assert(fclose(fp) == 0);
}

static bool installed(const char *name, const char *lang_ext)
{
	semanage_module_key_t *key = NULL;
	semanage_module_info_t *info = NULL;
	const char *ext = NULL;
	bool found;

	assert(semanage_module_key_create(sh, &key) == 0);
	assert(semanage_module_key_set_name(sh, key, name) == 0);
	found = semanage_module_get_module_info(sh, key, &info) == 0;
	if (found) {
		assert(semanage_module_info_get_lang_ext(sh, info, &ext) == 0);
		assert(strcmp(ext, lang_ext) == 0);
		semanage_module_info_destroy(sh, info);
		free(info);
	}
	semanage_module_key_destroy(sh, key);
	free(key);
	return found;
}

/*
 * Install filename.@lang_ext and check that the store knows it as @expected
 * and not as @unexpected.
 */
static void check(const char *lang_ext, void (*write_module)(const char *path),
		  char *expected, const char *unexpected)
{
	char path[PATH_MAX];

	snprintf(path, sizeof(path), "%s/filename.%s", root, lang_ext);
	write_module(path);
	assert(semanage_module_install_file(sh, path) == 0);
	assert(installed(expected, lang_ext));
	assert(!installed(unexpected, lang_ext));
	assert(semanage_module_remove(sh, expected) == 0);
	assert(!installed(expected, lang_ext));
	cases++;
}

int main(void)
{
	char header[] = "header", filename[] = "filename";
	char path[PATH_MAX];
	FILE *fp;

	assert(mkdtemp(root));
	snprintf(path, sizeof(path), "%s/etc", root);
	assert(mkdir(path, 0700) == 0);
	snprintf(path, sizeof(path), "%s/etc/selinux", root);
	assert(mkdir(path, 0700) == 0);
	snprintf(path, sizeof(path), "%s/etc/selinux/semanage.conf", root);
	fp = fopen(path, "w");
	assert(fp);
	assert(fclose(fp) == 0);

	assert(semanage_set_root(root) == 0);
	sh = semanage_handle_create();
	assert(sh);
	semanage_msg_set_callback(sh, quiet, NULL);
	semanage_set_create_store(sh, 1);
	semanage_set_reload(sh, 0);
	semanage_set_store_root(sh, "");
	semanage_select_store(sh, "store", SEMANAGE_CON_DIRECT);
	assert(semanage_connect(sh) >= 0);
	assert(semanage_begin_transaction(sh) >= 0);

	/*
	 * A policy package is known by the name in its header, whatever the
	 * case of its extension: the compiler lookup ignores it as well.
	 */
	check("pp", write_package, header, "filename");
	check("PP", write_package, header, "filename");
	check("Pp", write_package, header, "filename");
	check("pP", write_package, header, "filename");
	/* Other languages have no header and are named after the file. */
	check("cil", write_cil, filename, "header");
	check("CIL", write_cil, filename, "header");

	assert(semanage_disconnect(sh) >= 0);
	semanage_handle_destroy(sh);
	assert(nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
	printf("Module names of installed files: %u cases passed.\n", cases);
	return 0;
}
