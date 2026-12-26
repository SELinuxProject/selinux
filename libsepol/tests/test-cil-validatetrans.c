#include "test-cil-validatetrans.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

static const char base[] = "(class file (read))\n"
			   "(class dir (read))\n"
			   "(classorder (file dir))\n"
			   "(classmap files (read))\n"
			   "(classmapping files read (file (read)))\n"
			   "(classmapping files read (dir (read)))\n"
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
			   "(type t)\n"
			   "(roletype r t)\n"
			   "(sidcontext kernel (u r t ((s0) (s0))))\n"
			   "(allow t self (file (read)))\n";

/* Right-nested, five operands: the stack grows to exactly CEXPR_MAXDEPTH. */
static const char max_depth[] = "(or (eq u1 u2) (or (eq r1 r2) (or (eq t1 t2)\n"
				"  (or (eq u1 u) (eq t3 t)))))";

/* Left-nested, six operands: the stack never holds more than two entries. */
static const char left_nested[] = "(or (or (or (or (or (eq u1 u2) (eq r1 r2))\n"
				  "  (eq t1 t2)) (eq u1 u)) (eq r1 r))\n"
				  "  (eq t3 t))";

/* Right-nested, six operands: one stack entry more than CEXPR_MAXDEPTH. */
static const char too_deep[] = "(or (eq u1 u2) (or (eq r1 r2) (or (eq t1 t2)\n"
			       "  (or (eq u1 u) (or (eq r1 r) (eq t3 t))))))";

int cil_validatetrans_test_init(void)
{
	return 0;
}

int cil_validatetrans_test_cleanup(void)
{
	return 0;
}

/*
 * Compile the base policy with one rule. When valid is set, the binary policy
 * must be generated and readable again; otherwise generating it must fail.
 */
static void test_rule(const char *keyword, const char *class, const char *expr,
		      int valid)
{
	cil_db_t *db = NULL;
	sepol_policydb_t *sepol_db = NULL;
	char cil[256];
	void *data = NULL;
	size_t len;
	int rc;

	rc = snprintf(cil, sizeof(cil), "(%s %s %s)\n", keyword, class, expr);
	CU_ASSERT_FATAL(rc > 0 && (size_t)rc < sizeof(cil));

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "rule.cil", cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	rc = cil_build_policydb(db, &sepol_db);
	if (valid) {
		CU_ASSERT_FATAL(rc == SEPOL_OK);
		/* Writing the image also parses it again as a check. */
		rc = sepol_policydb_to_image(NULL, sepol_db, &data, &len);
		CU_ASSERT(rc == 0);
	} else {
		CU_ASSERT(rc != SEPOL_OK);
	}

	free(data);
	sepol_policydb_free(sepol_db);
	cil_db_destroy(&db);
}

static void test_cil_validatetrans_depth(void)
{
	test_rule("validatetrans", "file", max_depth, 1);
	test_rule("validatetrans", "file", left_nested, 1);
	test_rule("validatetrans", "file", too_deep, 0);
}

static void test_cil_validatetrans_classmap_depth(void)
{
	test_rule("validatetrans", "files", max_depth, 1);
	test_rule("validatetrans", "files", left_nested, 1);
	test_rule("validatetrans", "files", too_deep, 0);
}

static void test_cil_mlsvalidatetrans_depth(void)
{
	test_rule("mlsvalidatetrans", "file", max_depth, 1);
	test_rule("mlsvalidatetrans", "file", left_nested, 1);
	/* Without MLS the statement is left out of the binary policy. */
	test_rule("mlsvalidatetrans", "file", too_deep, !mls);
}

int cil_validatetrans_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_validatetrans_depth",
				test_cil_validatetrans_depth)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_validatetrans_classmap_depth",
				test_cil_validatetrans_classmap_depth)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_mlsvalidatetrans_depth",
				test_cil_mlsvalidatetrans_depth)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
