#include "test-cil-neverallowx.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

#include <string.h>

#define ARRAY_SIZE(a) (sizeof(a) / sizeof(*a))

extern int mls;

/*
 * The permissions of the two classes are ordered so that ioctl of one class
 * has the value of read of the other one, and nlmsg of one class has the
 * value of write of the other one.
 */
static const char base[] = "(class c1 (ioctl nlmsg read write))\n"
			   "(class c2 (read write ioctl nlmsg))\n"
			   "(classorder (c1 c2))\n"
			   "(classmap cm (p))\n"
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
			   "(allow t self (c1 (read write)))\n"
			   "(allow t self (c2 (read write)))\n";

static const char c1_first[] = "(classmapping cm p (c1 (ioctl nlmsg)))\n"
			       "(classmapping cm p (c2 (ioctl nlmsg)))\n";

static const char c2_first[] = "(classmapping cm p (c2 (ioctl nlmsg)))\n"
			       "(classmapping cm p (c1 (ioctl nlmsg)))\n";

#define NEVERALLOWX_IOCTL "(neverallowx t self (ioctl cm (0x1)))\n"
#define NEVERALLOWX_NLMSG "(neverallowx t self (nlmsg cm (0x1)))\n"

int cil_neverallowx_test_init(void)
{
	return 0;
}

int cil_neverallowx_test_cleanup(void)
{
	return 0;
}

/*
 * Build the policy with the classmap in the given order and tell whether the
 * neverallowx statement in rules is violated.
 */
static int violated(const char *mapping, const char *rules)
{
	cil_db_t *db = NULL;
	sepol_policydb_t *sepol_db = NULL;
	int violation;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);
	cil_set_disable_neverallow(db, 1);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "mapping.cil", mapping, strlen(mapping));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "rules.cil", rules, strlen(rules));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_build_policydb(db, &sepol_db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_check_neverallows_against_pdb(db, &sepol_db->p, &violation);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	sepol_policydb_free(sepol_db);
	cil_db_destroy(&db);

	return violation;
}

/*
 * A neverallowx on a classmap looks, in every class, at the ioctl or nlmsg
 * permission of that class. Allowing the permission that shares its value
 * with ioctl or nlmsg of another class of the classmap is no violation.
 */
static void test_cil_neverallowx_classmap_other_perm(void)
{
	CU_ASSERT_FALSE(violated(c1_first, NEVERALLOWX_IOCTL));
	CU_ASSERT_FALSE(violated(c2_first, NEVERALLOWX_IOCTL));
	CU_ASSERT_FALSE(violated(c1_first, NEVERALLOWX_NLMSG));
	CU_ASSERT_FALSE(violated(c2_first, NEVERALLOWX_NLMSG));
}

/*
 * Allowing ioctl or nlmsg itself is a violation, wherever its class comes in
 * the classmap.
 */
static void test_cil_neverallowx_classmap_violation(void)
{
	static const char *const rules[] = {
		NEVERALLOWX_IOCTL "(allow t self (c1 (ioctl)))\n",
		NEVERALLOWX_IOCTL "(allow t self (c2 (ioctl)))\n",
		NEVERALLOWX_NLMSG "(allow t self (c1 (nlmsg)))\n",
		NEVERALLOWX_NLMSG "(allow t self (c2 (nlmsg)))\n",
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(rules); i++) {
		CU_ASSERT_TRUE(violated(c1_first, rules[i]));
		CU_ASSERT_TRUE(violated(c2_first, rules[i]));
	}
}

int cil_neverallowx_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_neverallowx_classmap_other_perm",
				test_cil_neverallowx_classmap_other_perm)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_neverallowx_classmap_violation",
				test_cil_neverallowx_classmap_violation)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
