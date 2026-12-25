#include "test-cil-constraint.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

static const char base[] = "(class file (read write))\n"
			   "(classorder (file))\n"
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

static const char *const level_exprs[] = {
	"(dom l1 l2)",
	"(domby l1 h2)",
	"(incomp h1 l2)",
	"(eq h1 h2)",
	"(neq l1 h1)",
	"(dom l2 h2)",
	"(not (dom l1 l2))",
	"(or (eq t1 t2) (dom l1 l2))",
	"(and (dom l1 l2) (eq u1 u))",
	NULL,
};

static const char *const plain_exprs[] = {
	"(eq u1 u2)",
	"(dom r1 r2)",
	"(or (eq t1 t2) (neq t2 t))",
	NULL,
};

int cil_constraint_test_init(void)
{
	return 0;
}

int cil_constraint_test_cleanup(void)
{
	return 0;
}

/*
 * Build the base policy plus "(<rule> <expr>)", once per expression. Either
 * the build fails, or its result survives being written and parsed again.
 */
static void test_exprs(const char *rule, const char *const *exprs, int valid)
{
	cil_db_t *db;
	sepol_policydb_t *sepol_db;
	char cil[128];
	void *image;
	size_t len;
	int rc;

	for (; *exprs; exprs++) {
		db = NULL;
		sepol_db = NULL;
		image = NULL;

		snprintf(cil, sizeof(cil), "(%s %s)\n", rule, *exprs);

		cil_db_init(&db);
		cil_set_mls(db, mls);

		rc = cil_add_file(db, "base.cil", base, strlen(base));
		CU_ASSERT_FATAL(rc == SEPOL_OK);
		rc = cil_add_file(db, "rule.cil", cil, strlen(cil));
		CU_ASSERT_FATAL(rc == SEPOL_OK);
		rc = cil_compile(db);
		CU_ASSERT_FATAL(rc == SEPOL_OK);

		rc = cil_build_policydb(db, &sepol_db);
		CU_ASSERT_EQUAL(rc == SEPOL_OK, valid);
		if (rc == SEPOL_OK) {
			/* The image is validated by parsing it again. */
			rc = sepol_policydb_to_image(NULL, sepol_db, &image,
						     &len);
			CU_ASSERT_EQUAL(rc, 0);
		}

		free(image);
		sepol_policydb_free(sepol_db);
		cil_db_destroy(&db);
	}
}

/* Comparing levels is only meaningful when the policy is MLS. */
static void test_cil_constraint_levels(void)
{
	test_exprs("constrain (file (read))", level_exprs, mls);
	test_exprs("validatetrans file", level_exprs, mls);
}

/* Without MLS the mls* statements are dropped, so they always build. */
static void test_cil_constraint_mls_levels(void)
{
	test_exprs("mlsconstrain (file (read))", level_exprs, 1);
	test_exprs("mlsvalidatetrans file", level_exprs, 1);
}

static void test_cil_constraint_no_levels(void)
{
	test_exprs("constrain (file (read))", plain_exprs, 1);
	test_exprs("validatetrans file", plain_exprs, 1);
}

static const char *const l1_right_exprs[] = {
	"(dom l2 l1)", "(dom l1 l1)",	      "(dom h1 l1)", "(dom h2 l1)",
	"(eq t1 l1)",  "(not (domby l2 l1))", NULL,
};

static const char *const level_pair_exprs[] = {
	"(domby l1 l2)",
	"(domby l1 h2)",
	"(domby h1 l2)",
	"(domby h1 h2)",
	"(domby l1 h1)",
	"(domby l2 h2)",
	NULL,
};

static char log_buf[1024];

static void capture_log_handler(__attribute__((unused)) int lvl,
				const char *msg)
{
	size_t len = strlen(log_buf);

	snprintf(log_buf + len, sizeof(log_buf) - len, "%s", msg);
}

static void stderr_log_handler(__attribute__((unused)) int lvl, const char *msg)
{
	fprintf(stderr, "%s", msg);
}

/* Is "(<rule> <expr>)" compiled, whatever it then builds to? */
static int compile_expr(const char *rule, const char *expr)
{
	cil_db_t *db = NULL;
	char cil[128];
	int rc;

	snprintf(cil, sizeof(cil), "(%s %s)\n", rule, expr);
	log_buf[0] = '\0';

	cil_db_init(&db);
	cil_set_mls(db, mls);
	cil_set_log_handler(capture_log_handler);
	rc = cil_add_file(db, "base.cil", base, strlen(base));
	if (rc == SEPOL_OK)
		rc = cil_add_file(db, "rule.cil", cil, strlen(cil));
	if (rc == SEPOL_OK)
		rc = cil_compile(db);
	cil_set_log_handler(stderr_log_handler);
	cil_db_destroy(&db);

	return rc;
}

/*
 * The binary policy has no l1 for the right side of a comparison, as it has
 * no u1, r1 or t1 there: "(dom l2 l1)" must not be taken for "(dom l2 h2)".
 */
static void test_cil_constraint_l1_on_right(void)
{
	static const char *const rules[] = {
		"mlsconstrain (file (write))",
		"constrain (file (write))",
		"mlsvalidatetrans file",
		"validatetrans file",
		NULL,
	};
	const char *const *rule, *const *expr;

	for (rule = rules; *rule; rule++) {
		for (expr = l1_right_exprs; *expr; expr++) {
			CU_ASSERT_NOT_EQUAL(compile_expr(*rule, *expr),
					    SEPOL_OK);
			CU_ASSERT_PTR_NOT_NULL(
				strstr(log_buf,
				       "l1 are not allowed on the right side"));
		}
		for (expr = level_pair_exprs; *expr; expr++)
			CU_ASSERT_EQUAL(compile_expr(*rule, *expr), SEPOL_OK);
	}
}

int cil_constraint_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_constraint_l1_on_right",
				test_cil_constraint_l1_on_right)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_constraint_levels",
				test_cil_constraint_levels)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_constraint_mls_levels",
				test_cil_constraint_mls_levels)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_constraint_no_levels",
				test_cil_constraint_no_levels)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
