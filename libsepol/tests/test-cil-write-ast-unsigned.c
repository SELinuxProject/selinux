#include "test-cil-write-ast-unsigned.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

static const char base[] = "(class file (read))\n"
			   "(classorder (file))\n"
			   "(sid xen)\n"
			   "(sidorder (xen))\n"
			   "(category c0)\n"
			   "(categoryorder (c0))\n"
			   "(sensitivity s0)\n"
			   "(sensitivityorder (s0))\n"
			   "(user u)\n"
			   "(role r)\n"
			   "(type t)\n"
			   "(userrole u r)\n"
			   "(roletype r t)\n"
			   "(userlevel u (s0))\n"
			   "(userrange u ((s0) (s0)))\n"
			   "(sidcontext xen (u r t ((s0) (s0))))\n"
			   "(allow t self (file (read)))\n";

#define CONTEXT "(u r t ((s0) (s0)))"

/* Xen statements whose numbers need the most significant bit. */
static const char *const xen_statements[] = {
	"(pcidevicecon 2147483648 " CONTEXT ")\n",
	"(pcidevicecon 4294967295 " CONTEXT ")\n",
	"(ioportcon 2147483648 " CONTEXT ")\n",
	"(ioportcon (2147483649 4294967295) " CONTEXT ")\n",
	"(iomemcon (9223372036854775808 18446744073709551615) " CONTEXT ")\n",
};

int cil_write_ast_unsigned_test_init(void)
{
	return 0;
}

int cil_write_ast_unsigned_test_cleanup(void)
{
	return 0;
}

/*
 * The AST writer has to print the statement exactly as given, and its
 * output has to compile into a Xen policy again.
 */
static void test_statement(int (*write_ast)(FILE *, cil_db_t *),
			   const char *statement)
{
	cil_db_t *db = NULL;
	sepol_policydb_t *sepol_db = NULL;
	char *buf = NULL;
	size_t len = 0;
	FILE *out;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "xen.cil", statement, strlen(statement));
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(write_ast(out, db) == SEPOL_OK);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);
	cil_db_destroy(&db);

	CU_ASSERT_PTR_NOT_NULL(strstr(buf, statement));

	cil_db_init(&db);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_XEN);

	rc = cil_add_file(db, "ast.cil", buf, len);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_build_policydb(db, &sepol_db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	sepol_policydb_free(sepol_db);
	cil_db_destroy(&db);
	free(buf);
}

static void test_xen_statements(int (*write_ast)(FILE *, cil_db_t *))
{
	size_t i;

	for (i = 0; i < sizeof(xen_statements) / sizeof(*xen_statements); i++)
		test_statement(write_ast, xen_statements[i]);
}

static void test_cil_write_build_ast_unsigned(void)
{
	test_xen_statements(cil_write_build_ast);
}

static void test_cil_write_resolve_ast_unsigned(void)
{
	test_xen_statements(cil_write_resolve_ast);
}

static void test_cil_write_post_ast_unsigned(void)
{
	test_xen_statements(cil_write_post_ast);
}

int cil_write_ast_unsigned_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_write_build_ast_unsigned",
				test_cil_write_build_ast_unsigned)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_write_resolve_ast_unsigned",
				test_cil_write_resolve_ast_unsigned)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_write_post_ast_unsigned",
				test_cil_write_post_ast_unsigned)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
