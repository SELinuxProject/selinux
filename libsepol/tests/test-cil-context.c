#include "test-cil-context.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * staff may use s0 - s0:c0 and secadm s0:c0 - s0:c0,c1, both with the roles r
 * and object_r.
 */
static const char base_policy[] =
	"(mls true)\n"
	"(class file (read))\n"
	"(classorder (file))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(category c0)\n"
	"(category c1)\n"
	"(categoryorder (c0 c1))\n"
	"(sensitivitycategory s0 (c0 c1))\n"
	"(type t)\n"
	"(role r)\n"
	"(role object_r)\n"
	"(roletype r t)\n"
	"(roletype object_r t)\n"
	"(allow t self (file (read)))\n"
	"(user staff)\n"
	"(userrole staff r)\n"
	"(userrole staff object_r)\n"
	"(userlevel staff (s0))\n"
	"(userrange staff ((s0) (s0 (c0))))\n"
	"(user secadm)\n"
	"(userrole secadm r)\n"
	"(userrole secadm object_r)\n"
	"(userlevel secadm (s0 (c0)))\n"
	"(userrange secadm ((s0 (c0)) (s0 (c0 c1))))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(sidcontext kernel (staff r t ((s0) (s0))))\n";

static void quiet_log_handler(__attribute__((unused)) int lvl,
			      __attribute__((unused)) const char *msg)
{
}

int cil_context_test_init(void)
{
	cil_set_log_handler(quiet_log_handler);
	return 0;
}

int cil_context_test_cleanup(void)
{
	return 0;
}

/*
 * Compile the base policy together with the given statements. What compiles
 * must also make a binary policy that libsepol reads: sepol_policydb_to_image()
 * writes the policy and reads it back.
 */
static int compile_with(const char *statements)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	void *image = NULL;
	size_t len = 0;
	int rc;

	cil_db_init(&db);

	CU_ASSERT_FATAL(cil_add_file(db, "base", base_policy,
				     strlen(base_policy)) == SEPOL_OK);
	CU_ASSERT_FATAL(cil_add_file(db, "statements", statements,
				     strlen(statements)) == SEPOL_OK);

	rc = cil_compile(db);
	if (rc == SEPOL_OK) {
		CU_ASSERT_FATAL(cil_build_policydb(db, &pdb) == SEPOL_OK);
		CU_ASSERT(sepol_policydb_to_image(NULL, pdb, &image, &len) ==
			  0);
	}

	free(image);
	sepol_policydb_free(pdb);
	cil_db_destroy(&db);

	return rc;
}

/* Whether a portcon statement with the given context compiles. */
static int valid(const char *user, const char *role, const char *low,
		 const char *high)
{
	char statement[128];

	snprintf(statement, sizeof(statement),
		 "(portcon tcp 1 (%s %s t (%s %s)))", user, role, low, high);

	return compile_with(statement) == SEPOL_OK;
}

/*
 * The range of a context has to be within the range of its user, which
 * includes the categories: the low level needs the categories of the user's
 * low level and the high level may not have any but those of the user's high
 * level. libsepol refuses to read a policy with any other context, unless its
 * role is object_r.
 */
static void test_cil_context_user_range_categories(void)
{
	/* within the user's range */
	CU_ASSERT_TRUE(valid("staff", "r", "(s0)", "(s0)"));
	CU_ASSERT_TRUE(valid("staff", "r", "(s0)", "(s0 (c0))"));
	CU_ASSERT_TRUE(valid("secadm", "r", "(s0 (c0))", "(s0 (c0))"));
	CU_ASSERT_TRUE(valid("secadm", "r", "(s0 (c0 c1))", "(s0 (c0 c1))"));

	/* high level with a category that the user's high level lacks */
	CU_ASSERT_FALSE(valid("staff", "r", "(s0)", "(s0 (c1))"));
	CU_ASSERT_FALSE(valid("staff", "r", "(s0)", "(s0 (range c0 c1))"));

	/* low level without a category of the user's low level */
	CU_ASSERT_FALSE(valid("secadm", "r", "(s0)", "(s0 (c0))"));
	CU_ASSERT_FALSE(valid("secadm", "r", "(s0 (c1))", "(s0 (c0 c1))"));

	/* object_r contexts are not held to the user's range */
	CU_ASSERT_TRUE(valid("staff", "object_r", "(s0)", "(s0 (c1))"));
	CU_ASSERT_TRUE(valid("secadm", "object_r", "(s0)", "(s0)"));

	/* named ranges and contexts */
	CU_ASSERT(compile_with("(levelrange lr ((s0) (s0 (c1))))\n"
			       "(context ctx (staff r t lr))\n"
			       "(portcon tcp 1 ctx)\n") != SEPOL_OK);

	/* another labeling statement */
	CU_ASSERT(compile_with("(sid unlabeled)\n"
			       "(sidorder (kernel unlabeled))\n"
			       "(sidcontext unlabeled\n"
			       " (staff r t ((s0) (s0 (c1)))))\n") != SEPOL_OK);
}

int cil_context_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_context_user_range_categories",
				test_cil_context_user_range_categories)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
