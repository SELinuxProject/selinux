#include "test-cil-userlevel.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include <string.h>

extern int mls;

/* A complete policy, except that staff_u has neither level nor range yet. */
static const char base[] = "(class file (read))\n"
			   "(classorder (file))\n"
			   "(sid kernel)\n"
			   "(sidorder (kernel))\n"
			   "(sensitivity s0)\n"
			   "(sensitivity s1)\n"
			   "(sensitivityorder (s0 s1))\n"
			   "(sensitivityalias secret)\n"
			   "(sensitivityaliasactual secret s1)\n"
			   "(category c0)\n"
			   "(category c1)\n"
			   "(categoryorder (c0 c1))\n"
			   "(categoryalias blue)\n"
			   "(categoryaliasactual blue c1)\n"
			   "(categoryset both (range c0 c1))\n"
			   "(sensitivitycategory s0 (c0 c1))\n"
			   "(sensitivitycategory s1 (c0 c1))\n"
			   "(level low (s0))\n"
			   "(level high (s1 (c0 c1)))\n"
			   "(levelrange low_low (low low))\n"
			   "(levelrange low_high (low high))\n"
			   "(role r)\n"
			   "(type kernel_t)\n"
			   "(roletype r kernel_t)\n"
			   "(allow kernel_t self (file (read)))\n"
			   "(user u)\n"
			   "(userrole u r)\n"
			   "(userlevel u low)\n"
			   "(userrange u low_low)\n"
			   "(sidcontext kernel (u r kernel_t low_low))\n"
			   "(user staff_u)\n"
			   "(userrole staff_u r)\n"
			   "(macro set_level ((level l))\n"
			   "  (userlevel staff_u l))\n"
			   "(macro set_range ((levelrange lr))\n"
			   "  (userrange staff_u lr))\n";

static const char one_level[] = "(userlevel staff_u low)\n";
static const char one_range[] = "(userrange staff_u low_high)\n";

int cil_userlevel_test_init(void)
{
	return 0;
}

int cil_userlevel_test_cleanup(void)
{
	return 0;
}

static int compile(const char *common, const char *first, const char *second)
{
	cil_db_t *db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "common.cil", common, strlen(common));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "first.cil", first, strlen(first));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "second.cil", second, strlen(second));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);

	cil_db_destroy(&db);

	return rc;
}

/* Each of a and b compiles when given twice; mixing them fails both ways. */
static void check_conflict(const char *common, const char *a, const char *b)
{
	CU_ASSERT_EQUAL(compile(common, a, a), SEPOL_OK);
	CU_ASSERT_EQUAL(compile(common, b, b), SEPOL_OK);
	CU_ASSERT_NOT_EQUAL(compile(common, a, b), SEPOL_OK);
	CU_ASSERT_NOT_EQUAL(compile(common, b, a), SEPOL_OK);
}

static void check_no_conflict(const char *common, const char *a, const char *b)
{
	CU_ASSERT_EQUAL(compile(common, a, b), SEPOL_OK);
	CU_ASSERT_EQUAL(compile(common, b, a), SEPOL_OK);
}

static void test_cil_userlevel_conflict(void)
{
	check_conflict(one_range, "(userlevel staff_u (s0))",
		       "(userlevel staff_u (s1))");
	check_conflict(one_range, "(userlevel staff_u (s0))",
		       "(userlevel staff_u (s0 (c0)))");
	check_conflict(one_range, "(userlevel staff_u (s0 (c0)))",
		       "(userlevel staff_u (s0 (c1)))");
	check_conflict(one_range, "(userlevel staff_u (s0 (c0)))",
		       "(userlevel staff_u (s0 (range c0 c1)))");
	check_conflict(one_range, "(userlevel staff_u low)",
		       "(userlevel staff_u high)");
	check_conflict(one_range, "(userlevel staff_u low)",
		       "(call set_level ((s0 (both))))");
}

static void test_cil_userrange_conflict(void)
{
	check_conflict(one_level, "(userrange staff_u ((s0) (s0)))",
		       "(userrange staff_u ((s0) (s1 (c0))))");
	check_conflict("(userlevel staff_u (s1))\n",
		       "(userrange staff_u ((s0) (s1)))",
		       "(userrange staff_u ((s1) (s1)))");
	check_conflict(one_level, "(userrange staff_u (low (s1 (c0))))",
		       "(userrange staff_u (low (s1 (all))))");
	check_conflict("(userlevel staff_u high)\n",
		       "(userrange staff_u ((s0 (c0)) high))",
		       "(userrange staff_u ((s0 (c1)) high))");
	check_conflict(one_level, "(userrange staff_u low_low)",
		       "(userrange staff_u low_high)");
	check_conflict(one_level, "(userrange staff_u low_high)",
		       "(call set_range ((low (s1 (not (c0))))))");
}

/* Repeating a value is fine, no matter how each statement spells it. */
static void test_cil_userlevel_same_value(void)
{
	check_no_conflict(one_range, "(userlevel staff_u high)",
			  "(userlevel staff_u (s1 (c1 c0)))");
	check_no_conflict(one_range, "(userlevel staff_u (s1 (c0 c1)))",
			  "(userlevel staff_u (secret (c0 blue)))");
	check_no_conflict(one_range, "(userlevel staff_u (s1 (both)))",
			  "(userlevel staff_u (s1 (range c0 c1)))");
	check_no_conflict(one_range, "(userlevel staff_u (s0))",
			  "(userlevel staff_u (s0 (not (all))))");
	check_no_conflict(one_range, "(userlevel staff_u high)",
			  "(call set_level ((s1 (all))))");

	check_no_conflict(one_level, "(userrange staff_u low_high)",
			  "(userrange staff_u ((s0) (secret (blue c0))))");
	check_no_conflict(one_level, "(userrange staff_u (low (s1 (both))))",
			  "(userrange staff_u ((s0) (s1 (range c0 c1))))");
	check_no_conflict(one_level, "(userrange staff_u low_high)",
			  "(call set_range ((low (s1 (all)))))");
}

/* Statements that never reach the policy cannot conflict with it. */
static void test_cil_userlevel_unused(void)
{
	static const char disabled[] =
		"(optional o\n"
		"  (userlevel staff_u high)\n"
		"  (userrange staff_u low_low)\n"
		"  (allow missing_t self (file (read))))\n";
	static const char abstract[] = "(block b\n"
				       "  (blockabstract b)\n"
				       "  (userlevel staff_u high)\n"
				       "  (userrange staff_u low_low))\n";

	check_no_conflict(one_level, one_range, disabled);
	check_no_conflict(one_range, one_level, disabled);
	check_no_conflict(one_level, one_range, abstract);
	check_no_conflict(one_range, one_level, abstract);
}

int cil_userlevel_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_userlevel_conflict",
				test_cil_userlevel_conflict)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_userrange_conflict",
				test_cil_userrange_conflict)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_userlevel_same_value",
				test_cil_userlevel_same_value)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_userlevel_unused",
				test_cil_userlevel_unused)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
