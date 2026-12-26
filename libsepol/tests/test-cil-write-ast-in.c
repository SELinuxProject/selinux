#include "test-cil-write-ast-in.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int cil_write_ast_in_test_init(void)
{
	return 0;
}

int cil_write_ast_in_test_cleanup(void)
{
	return 0;
}

static char *write_build_ast(const char *cil)
{
	cil_db_t *db = NULL;
	char *buf = NULL;
	size_t len = 0;
	FILE *out;
	int rc;

	cil_db_init(&db);

	rc = cil_add_file(db, "test.cil", cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	rc = cil_write_build_ast(out, db);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	cil_db_destroy(&db);

	return buf;
}

/*
 * An in-statement written from the build AST has to carry its before/after
 * keyword, and parsing that output again has to yield the very same statement.
 */
static void test_in(const char *cil, const char *expected)
{
	char *first, *second;

	first = write_build_ast(cil);
	CU_ASSERT_PTR_NOT_NULL(strstr(first, expected));

	second = write_build_ast(first);
	CU_ASSERT_PTR_NOT_NULL(strstr(second, expected));

	free(first);
	free(second);
}

static void test_cil_write_ast_in_after(void)
{
	test_in("(in after b (type t))", "(in after b\n");
	test_in("(in after before (type t))", "(in after before\n");
	test_in("(in after b)", "(in after b)\n");
}

static void test_cil_write_ast_in_before(void)
{
	test_in("(in before b (type t))", "(in before b\n");
	test_in("(in before after (type t))", "(in before after\n");
	test_in("(in before b)", "(in before b)\n");
}

static void test_cil_write_ast_in_default(void)
{
	test_in("(in b (type t))", "(in before b\n");
	test_in("(in after (type t))", "(in before after\n");
}

int cil_write_ast_in_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_write_ast_in_after",
				test_cil_write_ast_in_after)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_write_ast_in_before",
				test_cil_write_ast_in_before)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_write_ast_in_default",
				test_cil_write_ast_in_default)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
