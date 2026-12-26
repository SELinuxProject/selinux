#include "test-cil-levels.h"

#include "helpers.h"

#include <sepol/cil/cil.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The categories are declared in the reverse of their categoryorder. */
static const char base[] = "(class file (read))\n"
			   "(classorder (file))\n"
			   "(sid kernel)\n"
			   "(sidorder (kernel))\n"
			   "(category c4)\n"
			   "(category c3)\n"
			   "(category c2)\n"
			   "(category c1)\n"
			   "(category c0)\n"
			   "(categoryorder (c0 c1 c2 c3 c4))\n"
			   "(categoryalias a3)\n"
			   "(categoryaliasactual a3 c3)\n"
			   "(categoryset middle (range c1 c3))\n"
			   "(sensitivity s0)\n"
			   "(sensitivity s1)\n"
			   "(sensitivityorder (s0 s1))\n"
			   "(sensitivityalias high)\n"
			   "(sensitivityaliasactual high s1)\n"
			   "(user u)\n"
			   "(role r)\n"
			   "(userrole u r)\n"
			   "(userlevel u (s0))\n"
			   "(userrange u ((s0) (s0)))\n"
			   "(type t)\n"
			   "(roletype r t)\n"
			   "(sidcontext kernel (u r t ((s0) (s0))))\n"
			   "(allow t self (file (read)))\n"
			   "(mlsconstrain (file (read)) (dom h1 l2))\n";

int cil_levels_test_init(void)
{
	return 0;
}

int cil_levels_test_cleanup(void)
{
	return 0;
}

/*
 * A policy.conf may hold a single level statement for each sensitivity,
 * however many sensitivitycategory statements give it categories. Compare
 * everything written between the category declarations and the MLS
 * constraints with the expected level statements, so that a surplus one is
 * noticed as well.
 */
static void test_levels(const char *cil, const char *levels)
{
	cil_db_t *db = NULL;
	char *buf = NULL, *start, *end;
	size_t len = 0;
	FILE *out;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, 1);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "levels.cil", cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	cil_write_policy_conf(out, db);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	start = strstr(buf, "\nlevel ");
	CU_ASSERT_PTR_NOT_NULL_FATAL(start);
	end = strstr(start, "\nmlsconstrain ");
	CU_ASSERT_PTR_NOT_NULL_FATAL(end);
	*end = '\0';
	CU_ASSERT_STRING_EQUAL(start + 1, levels);

	free(buf);
	cil_db_destroy(&db);
}

static void test_cil_levels_single(void)
{
	test_levels("(sensitivitycategory s0 (c0 c1 c2 c4))\n",
		    "level s0:c0.c2,c4;\n"
		    "level s1;");
}

/* Neighbouring categories from different statements are joined in a range. */
static void test_cil_levels_multiple(void)
{
	test_levels("(sensitivitycategory s0 (c2))\n"
		    "(sensitivitycategory s1 (c4 c2 c0))\n"
		    "(sensitivitycategory s0 (c0))\n"
		    "(sensitivitycategory high (c1 a3))\n"
		    "(sensitivitycategory s0 (c4))\n"
		    "(sensitivitycategory s0 (c1))\n",
		    "level s0:c0.c2,c4;\n"
		    "level s1:c0.c4;");
}

/* A category associated several times is still written only once. */
static void test_cil_levels_overlap(void)
{
	test_levels("(macro assoc ((sensitivity s))\n"
		    "  (sensitivitycategory s (middle)))\n"
		    "(call assoc (s0))\n"
		    "(call assoc (s0))\n"
		    "(sensitivitycategory s0 (c3 c1 c3))\n"
		    "(call assoc (s1))\n"
		    "(sensitivitycategory s1 (range c2 c4))\n",
		    "level s0:c1.c3;\n"
		    "level s1:c1.c4;");
}

/* An expression that selects no category adds no colon and no comma. */
static void test_cil_levels_empty(void)
{
	test_levels("(sensitivitycategory s0 (not (all)))\n"
		    "(sensitivitycategory s0 (c0))\n"
		    "(sensitivitycategory s0 (not (all)))\n"
		    "(sensitivitycategory s0 (c2))\n"
		    "(sensitivitycategory s1 (not (all)))\n",
		    "level s0:c0,c2;\n"
		    "level s1;");
}

int cil_levels_add_tests(CU_pSuite suite)
{
	if (NULL ==
	    CU_add_test(suite, "cil_levels_single", test_cil_levels_single)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_levels_multiple",
				test_cil_levels_multiple)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL ==
	    CU_add_test(suite, "cil_levels_overlap", test_cil_levels_overlap)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL ==
	    CU_add_test(suite, "cil_levels_empty", test_cil_levels_empty)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
