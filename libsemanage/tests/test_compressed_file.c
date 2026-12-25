/* SPDX-License-Identifier: LGPL-2.1-or-later */

/*  The purpose of this file is to provide unit tests of the functions in:
 *
 *  libsemanage/src/compressed_file.c
 *
 */

#include "compressed_file.h"

#include "utilities.h"
#include "test_compressed_file.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <bzlib.h>

/* compressed_file.h */
void test_map_compressed_file_single_stream(void);
void test_map_compressed_file_multi_stream(void);
void test_map_compressed_file_stream_boundary(void);
void test_map_compressed_file_trailing_data(void);

static const char *const bz2_file = "./test-compressed-file.bz2";

static const char types[] = "(type webapp_t)\n(roletype object_r webapp_t)\n";
static const char rules[] = "(allow webapp_t self (file (read)))\n";
static const char module[] = "(type webapp_t)\n(roletype object_r webapp_t)\n"
			     "(allow webapp_t self (file (read)))\n";

/* helper: append "data" to "fp" as one bzip2 stream, return its length */
static int write_stream(FILE *fp, const char *data, unsigned int len)
{
	unsigned int clen = len + len / 100 + 600;
	char *cdata = malloc(clen);
	int rc;

	if (!cdata)
		return -1;

	rc = BZ2_bzBuffToBuffCompress(cdata, &clen, (char *)data, len, 9, 0, 0);
	if (rc != BZ_OK || fwrite(cdata, 1, clen, fp) != clen)
		rc = -1;
	else
		rc = clen;

	free(cdata);
	return rc;
}

/* helper: assert that the test file is read as "len" bytes of "expected",
 * or as "len" bytes that were not decompressed if "expected" is NULL */
static void assert_contents(const char *expected, size_t len)
{
	struct file_contents contents = {};

	setup_handle(SH_HANDLE);

	CU_ASSERT_EQUAL_FATAL(map_compressed_file(sh, bz2_file, &contents), 0);
	CU_ASSERT_EQUAL(contents.compressed, expected != NULL);
	CU_ASSERT_EQUAL(contents.len, len);
	if (expected && contents.len == len)
		CU_ASSERT(memcmp(contents.data, expected, len) == 0);

	unmap_compressed_file(&contents);
	cleanup_handle(SH_HANDLE);
}

int compressed_file_test_init(void)
{
	return 0;
}

int compressed_file_test_cleanup(void)
{
	unlink(bz2_file);
	return 0;
}

int compressed_file_add_tests(CU_pSuite suite)
{
	CU_add_test(suite, "map_compressed_file_single_stream",
		    test_map_compressed_file_single_stream);
	CU_add_test(suite, "map_compressed_file_multi_stream",
		    test_map_compressed_file_multi_stream);
	CU_add_test(suite, "map_compressed_file_stream_boundary",
		    test_map_compressed_file_stream_boundary);
	CU_add_test(suite, "map_compressed_file_trailing_data",
		    test_map_compressed_file_trailing_data);

	return 0;
}

/* Function map_compressed_file: a file holding one bzip2 stream */
void test_map_compressed_file_single_stream(void)
{
	FILE *fp = fopen(bz2_file, "w");

	CU_ASSERT_PTR_NOT_NULL_FATAL(fp);
	CU_ASSERT(write_stream(fp, module, strlen(module)) > 0);
	fclose(fp);

	assert_contents(module, strlen(module));
}

/* Function map_compressed_file: a file holding several bzip2 streams, as
 * written by "bzip2 -c a b > c.bz2", is read to its end */
void test_map_compressed_file_multi_stream(void)
{
	FILE *fp = fopen(bz2_file, "w");

	CU_ASSERT_PTR_NOT_NULL_FATAL(fp);
	CU_ASSERT(write_stream(fp, types, strlen(types)) > 0);
	CU_ASSERT(write_stream(fp, rules, strlen(rules)) > 0);
	fclose(fp);

	assert_contents(module, strlen(module));

	/* streams without any data */
	fp = fopen(bz2_file, "w");
	CU_ASSERT_PTR_NOT_NULL_FATAL(fp);
	CU_ASSERT(write_stream(fp, "", 0) > 0);
	CU_ASSERT(write_stream(fp, types, strlen(types)) > 0);
	CU_ASSERT(write_stream(fp, "", 0) > 0);
	CU_ASSERT(write_stream(fp, rules, strlen(rules)) > 0);
	CU_ASSERT(write_stream(fp, "", 0) > 0);
	fclose(fp);

	assert_contents(module, strlen(module));
}

/* Function map_compressed_file: a stream that ends where the block that
 * libbz2 read from the file ends, so that no unused bytes are left to tell
 * that another stream follows */
void test_map_compressed_file_stream_boundary(void)
{
	FILE *fp = fopen(bz2_file, "w");
	char expected[BZ_MAX_UNUSED];
	size_t n = 0;
	int len, empty_len, rc;

	CU_ASSERT_PTR_NOT_NULL_FATAL(fp);
	empty_len = write_stream(fp, "", 0);
	CU_ASSERT_FATAL(empty_len > 0);
	len = empty_len;

	/* one-line streams, until empty ones can fill the block exactly */
	while ((BZ_MAX_UNUSED - len) % empty_len != 0) {
		rc = write_stream(fp, "\n", 1);
		CU_ASSERT_FATAL(rc > 0 && len + rc < BZ_MAX_UNUSED);
		len += rc;
		expected[n++] = '\n';
	}
	for (; len < BZ_MAX_UNUSED; len += empty_len)
		CU_ASSERT(write_stream(fp, "", 0) == empty_len);

	CU_ASSERT(write_stream(fp, rules, strlen(rules)) > 0);
	memcpy(&expected[n], rules, strlen(rules));
	n += strlen(rules);
	fclose(fp);

	assert_contents(expected, n);
}

/* Function map_compressed_file: data after a stream that does not start
 * another stream is ignored as bzip2(1) does, but a stream that is not
 * complete fails the decompression */
void test_map_compressed_file_trailing_data(void)
{
	FILE *fp = fopen(bz2_file, "w");
	int len, len2;

	CU_ASSERT_PTR_NOT_NULL_FATAL(fp);
	len = write_stream(fp, types, strlen(types));
	CU_ASSERT_FATAL(len > 0);
	CU_ASSERT(fputs(rules, fp) >= 0);
	fclose(fp);

	assert_contents(types, strlen(types));

	/* truncated second stream */
	fp = fopen(bz2_file, "w");
	CU_ASSERT_PTR_NOT_NULL_FATAL(fp);
	len = write_stream(fp, types, strlen(types));
	CU_ASSERT_FATAL(len > 0);
	len2 = write_stream(fp, rules, strlen(rules));
	CU_ASSERT_FATAL(len2 > 0);
	fclose(fp);
	CU_ASSERT_FATAL(truncate(bz2_file, len + len2 / 2) == 0);

	assert_contents(NULL, len + len2 / 2);
}
