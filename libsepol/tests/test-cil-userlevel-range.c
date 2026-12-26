#include "test-cil-userlevel-range.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include <string.h>

#define ARRAY_SIZE(a) (sizeof(a) / sizeof(*a))

extern int mls;

/* A whole policy, except for the userrange and the userlevel of user u. */
static const char base[] = "(class file (read))\n"
			   "(classorder (file))\n"
			   "(sid kernel)\n"
			   "(sidorder (kernel))\n"
			   "(sensitivity s0)\n"
			   "(sensitivity s1)\n"
			   "(sensitivity s2)\n"
			   "(sensitivity s3)\n"
			   "(sensitivityorder (s0 s1 s2 s3))\n"
			   "(sensitivityalias middle)\n"
			   "(sensitivityaliasactual middle s1)\n"
			   "(category c0)\n"
			   "(category c1)\n"
			   "(category c2)\n"
			   "(category c3)\n"
			   "(categoryorder (c0 c1 c2 c3))\n"
			   "(sensitivitycategory s0 (all))\n"
			   "(sensitivitycategory s1 (c0 c1))\n"
			   "(sensitivitycategory s2 (all))\n"
			   "(sensitivitycategory s3 (all))\n"
			   "(level inside (s2 (c0 c1)))\n"
			   "(level above (s3 (c0)))\n"
			   "(levelrange named ((s1 (c0)) (s2 (c0 c1 c2))))\n"
			   "(macro setlevel ((level l)) (userlevel u l))\n"
			   "(user u)\n"
			   "(role r)\n"
			   "(userrole u r)\n"
			   "(type t)\n"
			   "(roletype r t)\n"
			   "(allow t self (file (read)))\n"
			   "(sidcontext kernel (u r t named))\n";

static const char *const ranges[] = {
	"(userrange u ((s1 (c0)) (s2 (c0 c1 c2))))\n",
	"(userrange u named)\n",
};

static const char *const valid_levels[] = {
	/* equal to the low or to the high end of the range */
	"(userlevel u (s1 (c0)))\n",
	"(userlevel u (s2 (c0 c1 c2)))\n",
	/* between the two ends */
	"(userlevel u (s1 (c0 c1)))\n",
	"(userlevel u (s2 (c0)))\n",
	"(userlevel u (middle (c0)))\n",
	"(userlevel u (s2 (range c0 c2)))\n",
	"(userlevel u (s2 (not (c3))))\n",
	"(userlevel u inside)\n",
	"(call setlevel (inside))\n",
	"(call setlevel ((s2 (c0 c2))))\n",
};

static const char *const invalid_levels[] = {
	/* sensitivity lower than the low end or higher than the high end */
	"(userlevel u (s0 (c0)))\n",
	"(userlevel u (s3 (c0)))\n",
	"(userlevel u above)\n",
	"(call setlevel (above))\n",
	"(call setlevel ((s3 (c0))))\n",
	/* lacks a category that the low end has */
	"(userlevel u (s2))\n",
	"(userlevel u (s2 (c1)))\n",
	/* has a category that the high end lacks */
	"(userlevel u (s2 (c0 c3)))\n",
	"(userlevel u (s2 (all)))\n",
	/* inside the range, but c2 is not associated with s1 */
	"(userlevel u (s1 (c0 c2)))\n",
};

int cil_userlevel_range_test_init(void)
{
	return 0;
}

int cil_userlevel_range_test_cleanup(void)
{
	return 0;
}

static int compile(const char *range, const char *level)
{
	cil_db_t *db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "range.cil", range, strlen(range));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "level.cil", level, strlen(level));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);

	cil_db_destroy(&db);

	return rc;
}

static void test_cil_userlevel_range_valid(void)
{
	size_t i, j;
	int rc;

	for (i = 0; i < ARRAY_SIZE(ranges); i++) {
		for (j = 0; j < ARRAY_SIZE(valid_levels); j++) {
			rc = compile(ranges[i], valid_levels[j]);
			CU_ASSERT_EQUAL(rc, SEPOL_OK);
		}
	}
}

static void test_cil_userlevel_range_invalid(void)
{
	size_t i, j;
	int rc;

	for (i = 0; i < ARRAY_SIZE(ranges); i++) {
		for (j = 0; j < ARRAY_SIZE(invalid_levels); j++) {
			rc = compile(ranges[i], invalid_levels[j]);
			CU_ASSERT_NOT_EQUAL(rc, SEPOL_OK);
		}
	}
}

int cil_userlevel_range_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_userlevel_range_valid",
				test_cil_userlevel_range_valid)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_userlevel_range_invalid",
				test_cil_userlevel_range_invalid)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
