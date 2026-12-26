#include "test-cil-filecon.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include <stdlib.h>
#include <string.h>

extern int mls;

static const char base[] = "(class file (read))\n"
			   "(classorder (file))\n"
			   "(sid kernel)\n"
			   "(sidorder (kernel))\n"
			   "(sensitivity s0)\n"
			   "(sensitivityorder (s0))\n"
			   "(user u)\n"
			   "(role r)\n"
			   "(type t)\n"
			   "(userrole u r)\n"
			   "(roletype r t)\n"
			   "(userlevel u (s0))\n"
			   "(userrange u ((s0) (s0)))\n"
			   "(context ctx (u r t ((s0) (s0))))\n"
			   "(sidcontext kernel ctx)\n"
			   "(allow t self (file (read)))\n";

int cil_filecon_test_init(void)
{
	return 0;
}

int cil_filecon_test_cleanup(void)
{
	return 0;
}

/*
 * Compile base together with one filecon statement. The file contexts must
 * be equal to expected, or the compile must fail when expected is NULL.
 */
static void test_filecon(const char *filecon, const char *expected)
{
	cil_db_t *db = NULL;
	char *fc = NULL;
	size_t size;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "filecon.cil", filecon, strlen(filecon));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);

	if (expected) {
		CU_ASSERT_FATAL(rc == SEPOL_OK);
		rc = cil_filecons_to_string(db, &fc, &size);
		CU_ASSERT_FATAL(rc == SEPOL_OK);
		CU_ASSERT_STRING_EQUAL(fc, expected);
		free(fc);
	} else {
		CU_ASSERT(rc != SEPOL_OK);
	}

	cil_db_destroy(&db);
}

static void test_cil_filecon_valid_context(void)
{
	const char *labeled = mls ? "/p\t--\tu:r:t:s0\n" : "/p\t--\tu:r:t\n";

	test_filecon("(filecon \"/p\" file ctx)\n", labeled);
	test_filecon("(filecon \"/p\" file (u r t ((s0) (s0))))\n", labeled);
	test_filecon("(filecon \"/p\" file ())\n", "/p\t--\t<<none>>\n");
}

/* <<none>> is spelled (); a list holding a single element is not a context. */
static void test_cil_filecon_one_element_list(void)
{
	test_filecon("(filecon \"/p\" file (ctx))\n", NULL);
	test_filecon("(filecon \"/p\" file (undeclared))\n", NULL);
	test_filecon("(filecon \"/p\" file ((u r t ((s0) (s0)))))\n", NULL);
	test_filecon("(filecon \"/p\" file (()))\n", NULL);
}

int cil_filecon_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_filecon_valid_context",
				test_cil_filecon_valid_context)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_filecon_one_element_list",
				test_cil_filecon_one_element_list)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
