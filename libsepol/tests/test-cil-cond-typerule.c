#include "test-cil-cond-typerule.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/avtab.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

#define REJECTED (-1)

static const char base[] = "(class file (read))\n"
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
			   "(type a_t)\n"
			   "(roletype r a_t)\n"
			   "(sidcontext kernel (u r a_t ((s0) (s0))))\n"
			   "(allow a_t self (file (read)))\n"
			   "(type x_t)\n"
			   "(type y_t)\n"
			   "(type z_t)\n"
			   "(boolean b1 false)\n"
			   "(boolean b2 false)\n";

static const char *const kinds[] = { "typetransition", "typechange",
				     "typemember" };

int cil_cond_typerule_test_init(void)
{
	return 0;
}

int cil_cond_typerule_test_cleanup(void)
{
	return 0;
}

/*
 * Build the policy in cil once per kind of type rule. The macros x, y and z
 * expand to type rules that share a key and differ only in their result.
 * The build either has to fail, or it has to leave nrules conditional rules
 * in a policy that libsepol accepts when reading it again.
 */
static void test_rules(const char *cil, int nrules)
{
	size_t i;

	for (i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
		cil_db_t *db = NULL;
		sepol_policydb_t *sepol_db = NULL;
		char macros[256];
		void *image = NULL;
		size_t len = 0;
		int rc;

		snprintf(macros, sizeof(macros),
			 "(macro x () (%s a_t a_t file x_t))\n"
			 "(macro y () (%s a_t a_t file y_t))\n"
			 "(macro z () (%s a_t a_t file z_t))\n",
			 kinds[i], kinds[i], kinds[i]);

		cil_db_init(&db);
		cil_set_mls(db, mls);

		rc = cil_add_file(db, "base.cil", base, strlen(base));
		CU_ASSERT_FATAL(rc == SEPOL_OK);
		rc = cil_add_file(db, "macros.cil", macros, strlen(macros));
		CU_ASSERT_FATAL(rc == SEPOL_OK);
		rc = cil_add_file(db, "rules.cil", cil, strlen(cil));
		CU_ASSERT_FATAL(rc == SEPOL_OK);
		rc = cil_compile(db);
		CU_ASSERT_FATAL(rc == SEPOL_OK);
		rc = cil_build_policydb(db, &sepol_db);

		if (nrules == REJECTED) {
			CU_ASSERT_EQUAL(rc, SEPOL_ERR);
		} else {
			CU_ASSERT_FATAL(rc == SEPOL_OK);
			CU_ASSERT_EQUAL(sepol_db->p.te_cond_avtab.nel,
					(uint32_t)nrules);
			/* Writing the image also reads it back. */
			rc = sepol_policydb_to_image(NULL, sepol_db, &image,
						     &len);
			CU_ASSERT_EQUAL(rc, 0);
			free(image);
		}

		sepol_policydb_free(sepol_db);
		cil_db_destroy(&db);
	}
}

/* Two conditionals cannot share a key, with equal or different results. */
static void test_cil_cond_typerule_other_cond(void)
{
	test_rules("(booleanif b1 (true (call x)))\n"
		   "(booleanif b2 (true (call x)))\n",
		   REJECTED);
	test_rules("(booleanif b1 (false (call x)))\n"
		   "(booleanif b2 (false (call x)))\n",
		   REJECTED);
	test_rules("(booleanif b1 (true (call x)))\n"
		   "(booleanif b2 (false (call x)))\n",
		   REJECTED);
	test_rules("(booleanif b1 (false (call x)))\n"
		   "(booleanif b2 (true (call x)))\n",
		   REJECTED);
	test_rules("(booleanif b1 (true (call x)) (false (call y)))\n"
		   "(booleanif b2 (true (call x)))\n",
		   REJECTED);
	test_rules("(booleanif b1 (true (call x)) (false (call y)))\n"
		   "(booleanif b2 (true (call y)))\n",
		   REJECTED);
	test_rules("(booleanif b1 (true (call x)))\n"
		   "(booleanif b2 (true (call y)))\n",
		   REJECTED);
}

/* Within one conditional, each branch takes a single rule for a key. */
static void test_cil_cond_typerule_same_cond(void)
{
	test_rules("(booleanif b1 (true (call x)) (false (call x)))\n", 2);
	test_rules("(booleanif b1 (true (call x)) (false (call y)))\n", 2);
	test_rules("(booleanif b1 (true (call x) (call x)))\n", 1);
	test_rules("(booleanif b1 (true (call x)))\n"
		   "(booleanif b1 (true (call x)))\n",
		   1);
	test_rules("(booleanif b1 (false (call x)))\n"
		   "(booleanif (not b1) (false (call y)))\n",
		   2);
	test_rules("(booleanif b1 (true (call x)) (false (call y) (call y)))\n",
		   2);
	test_rules("(booleanif b1 (true (call x)) (false (call y)))\n"
		   "(booleanif b1 (true (call x)) (false (call y)))\n",
		   2);
	test_rules("(booleanif b1 (true (call x) (call y)))\n", REJECTED);
	test_rules("(booleanif b1 (true (call x)) (false (call y) (call z)))\n",
		   REJECTED);
	test_rules("(booleanif b1 (true (call x)) (false (call y)))\n"
		   "(booleanif b1 (true (call y)))\n",
		   REJECTED);
}

int cil_cond_typerule_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_cond_typerule_other_cond",
				test_cil_cond_typerule_other_cond)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_cond_typerule_same_cond",
				test_cil_cond_typerule_same_cond)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
