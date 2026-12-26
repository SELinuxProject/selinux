#include "test-cil-write-ast-classorder.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

static const char policy[] = "(class file (read))\n"
			     "(class process (fork))\n"
			     "(classorder (file process))\n"
			     "(class dir (search))\n"
			     "(class fd (use))\n"
			     "(classorder (unordered dir fd))\n"
			     "(block b\n"
			     "  (class sock (bind))\n"
			     "  (classorder (unordered sock)))\n"
			     "(sid kernel)\n"
			     "(sidorder (kernel))\n"
			     "(category c0)\n"
			     "(categoryorder (c0))\n"
			     "(sensitivity s0)\n"
			     "(sensitivityorder (s0))\n"
			     "(user u)\n"
			     "(role r)\n"
			     "(userrole u r)\n"
			     "(userlevel u (s0))\n"
			     "(userrange u ((s0) (s0)))\n"
			     "(type kernel_t)\n"
			     "(roletype r kernel_t)\n"
			     "(sidcontext kernel (u r kernel_t ((s0) (s0))))\n"
			     "(allow kernel_t self (file (read)))\n";

int cil_write_ast_classorder_test_init(void)
{
	return 0;
}

int cil_write_ast_classorder_test_cleanup(void)
{
	return 0;
}

/*
 * Whatever the phase, a classorder statement written with the unordered
 * keyword has to come out with it, and an ordered one without it. After
 * resolution the class declared in the block is named with its full path.
 */
static void test_classorder(int (*write_ast)(FILE *out, cil_db_t *db),
			    const char *in_block)
{
	cil_db_t *db = NULL;
	char *buf = NULL;
	size_t len = 0;
	FILE *out;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "policy.cil", policy, strlen(policy));
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(write_ast(out, db) == SEPOL_OK);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "(classorder (file process))\n"));
	CU_ASSERT_PTR_NOT_NULL(
		strstr(buf, "(classorder (unordered dir fd))\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, in_block));

	free(buf);
	cil_db_destroy(&db);
}

static void test_cil_write_build_ast_classorder(void)
{
	test_classorder(cil_write_build_ast, "(classorder (unordered sock))\n");
}

static void test_cil_write_resolve_ast_classorder(void)
{
	test_classorder(cil_write_resolve_ast,
			"(classorder (unordered b.sock))\n");
}

static void test_cil_write_post_ast_classorder(void)
{
	test_classorder(cil_write_post_ast,
			"(classorder (unordered b.sock))\n");
}

int cil_write_ast_classorder_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_write_build_ast_classorder",
				test_cil_write_build_ast_classorder)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_write_resolve_ast_classorder",
				test_cil_write_resolve_ast_classorder)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_write_post_ast_classorder",
				test_cil_write_post_ast_classorder)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
