/* SPDX-License-Identifier: CC0-1.0 */
/*
 * A compiled fcontext file stores each regex as its string plus serialized
 * PCRE2 code. libselinux 3.8 to 3.11 compiled that code from "^regex$", which
 * also matches a path with a trailing newline and lets a top-level | split
 * the anchors. Such a file has the same format version as a current one, so
 * check that its code is not used for matching, while code serialized by the
 * current library still is.
 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <endian.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <selinux/label.h>
#include <selinux/selinux.h>
#include "label_file.h"
#include "regex.h"

static const struct {
	const char *regex_str; /* regex as written in file_contexts */
	const char *code; /* regex the serialized code is compiled from */
	const char *type;
} specs[] = {
	{ "/.*", "/.*", "default_t" },
	{ "/home/[^/]+/.+", "/home/[^/]+/.+", "user_home_t" },
	{ "/home/[^/]+/\\.ssh(/.*)?", "/home/[^/]+/\\.ssh(/.*)?",
	  "ssh_home_t" },
	{ "/srv/.*", "/srv/.*", "var_t" },
	{ "/srv/www[0-9]|/srv/http", "/srv/www[0-9]|/srv/http", "httpd_t" },
	/* Code that differs from the string tells which of them is used. */
	{ "/marker/string.*", "/marker/code.*", "marker_t" },
};

#define SPECS_NUM (sizeof(specs) / sizeof(specs[0]))

static void put_u8(FILE *fp, uint8_t value)
{
	assert(fwrite(&value, sizeof(value), 1, fp) == 1);
}

static void put_u16(FILE *fp, uint16_t value)
{
	value = htobe16(value);
	assert(fwrite(&value, sizeof(value), 1, fp) == 1);
}

static void put_u32(FILE *fp, uint32_t value)
{
	value = htobe32(value);
	assert(fwrite(&value, sizeof(value), 1, fp) == 1);
}

static void put_u64(FILE *fp, uint64_t value)
{
	value = htobe64(value);
	assert(fwrite(&value, sizeof(value), 1, fp) == 1);
}

static void put_bytes(FILE *fp, const void *bytes, size_t len)
{
	assert(fwrite(bytes, 1, len, fp) == len);
}

/* Serialize the regex the way libselinux 3.8 to 3.11 did. */
static void put_stale_regex(FILE *fp, const char *pattern)
{
	char anchored[64];
	pcre2_code *code;
	PCRE2_UCHAR *bytes;
	PCRE2_SIZE size, offset;
	int error;

	assert((size_t)snprintf(anchored, sizeof(anchored), "^%s$", pattern) <
	       sizeof(anchored));
	code = pcre2_compile((PCRE2_SPTR)anchored, PCRE2_ZERO_TERMINATED,
			     PCRE2_DOTALL, &error, &offset, NULL);
	assert(code);
	assert(pcre2_serialize_encode((const pcre2_code **)&code, 1, &bytes,
				      &size, NULL) == 1);
	put_u32(fp, size);
	put_bytes(fp, bytes, size);
	pcre2_serialize_free(bytes);
	pcre2_code_free(code);
}

/* Serialize the regex the way the library under test does. */
static void put_current_regex(FILE *fp, const char *pattern)
{
	struct regex_error_data error;
	struct regex_data *regex;

	assert(regex_prepare_data(&regex, pattern, &error, false) == 0);
	assert(regex_writef(regex, fp, 1) >= 0);
	regex_data_free(regex);
}

/* The format is described in utils/sefcontext_compile.c. */
static void write_bin(const char *path, bool stale)
{
	const char *version = regex_version(), *arch = regex_arch_string();
	FILE *fp = fopen(path, "we");
	char context[64];
	size_t prefix_len;

	assert(fp && version && arch);
	put_u32(fp, SELINUX_MAGIC_COMPILED_FCONTEXT);
	put_u32(fp, SELINUX_COMPILED_FCONTEXT_MAX_VERS);
	put_u32(fp, strlen(version));
	put_bytes(fp, version, strlen(version));
	put_u32(fp, strlen(arch));
	put_bytes(fp, arch, strlen(arch));
	put_u64(fp, SPECS_NUM);

	/* context table */
	put_u32(fp, SPECS_NUM);
	for (size_t i = 0; i < SPECS_NUM; i++) {
		int len = snprintf(context, sizeof(context),
				   "system_u:object_r:%s:s0", specs[i].type);
		assert(len > 0 && (size_t)len < sizeof(context));
		put_u16(fp, len);
		put_bytes(fp, context, len);
	}

	/* root node: no stem, no literal specs, all regex specs, no children */
	put_u16(fp, 1);
	put_u8(fp, '\0');
	put_u32(fp, 0);
	put_u32(fp, SPECS_NUM);
	for (size_t i = 0; i < SPECS_NUM; i++) {
		const char *regex_str = specs[i].regex_str;

		assert(regex_has_meta_chars(regex_str, &prefix_len));
		put_u32(fp, i + 1); /* context table index */
		put_u32(fp, i + 1); /* line number */
		put_u16(fp, strlen(regex_str) + 1);
		put_bytes(fp, regex_str, strlen(regex_str) + 1);
		put_u16(fp, prefix_len);
		put_u8(fp, LABEL_FILE_KIND_ALL);
		if (stale)
			put_stale_regex(fp, specs[i].code);
		else
			put_current_regex(fp, specs[i].code);
	}
	put_u32(fp, 0);
	assert(fclose(fp) == 0);
}

static void lookup(struct selabel_handle *handle, const char *path,
		   const char *type)
{
	char expected[64];
	char *context = NULL;

	assert(snprintf(expected, sizeof(expected), "system_u:object_r:%s:s0",
			type) > 0);
	assert(selabel_lookup_raw(handle, &context, path, 0) == 0);
	if (strcmp(context, expected)) {
		fprintf(stderr, "lookup of '%s': expected %s, got %s\n", path,
			expected, context);
		abort();
	}
	freecon(context);
}

int main(void)
{
	char dir[] = "/tmp/selinux-regex-anchoring-XXXXXX";
	char path[64], bin[64];
	struct selinux_opt opt = { SELABEL_OPT_PATH, path };
	unsigned int cases = 0;

	assert(mkdtemp(dir));
	assert(snprintf(path, sizeof(path), "%s/file_contexts", dir) > 0);
	assert(snprintf(bin, sizeof(bin), "%s.bin", path) > 0);

	for (int stale = 0; stale < 2; stale++) {
		struct selabel_handle *handle;

		/* Only the compiled file exists, so that one gets loaded. */
		write_bin(bin, stale);
		handle = selabel_open(SELABEL_CTX_FILE, &opt, 1);
		assert(handle);

		lookup(handle, "/home/alice/.ssh", "ssh_home_t");
		lookup(handle, "/home/alice/.ssh/id", "ssh_home_t");
		lookup(handle, "/srv/www1", "httpd_t");
		lookup(handle, "/srv/http", "httpd_t");

		/* "^regex$" matches these as well, the regex does not. */
		lookup(handle, "/home/alice/.ssh\n", "user_home_t");
		lookup(handle, "/srv/www1.evil", "var_t");
		lookup(handle, "/mnt/srv/http", "default_t");

		/* Current code is used as is, stale code is compiled anew. */
		lookup(handle, "/marker/code",
		       stale ? "default_t" : "marker_t");
		lookup(handle, "/marker/string",
		       stale ? "marker_t" : "default_t");

		selabel_close(handle);
		assert(unlink(bin) == 0);
		cases++;
	}

	assert(rmdir(dir) == 0);
	printf("Precompiled regex anchoring: %u cases passed.\n", cases);
	return 0;
}
