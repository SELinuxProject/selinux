#include "test-cil-policy-bounds.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>
#include <sepol/policydb.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

/* guest_r is bounded by user_r and guest_u by user_u; both stay within. */
static const char base_policy[] =
	"(class file (read write))\n"
	"(classorder (file))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(type user_t)\n"
	"(type guest_t)\n"
	"(type sysadm_t)\n"
	"(allow sysadm_t self (file (read write)))\n"
	"(role object_r)\n"
	"(role user_r)\n"
	"(role guest_r)\n"
	"(role sysadm_r)\n"
	"(roletype user_r user_t)\n"
	"(roletype user_r guest_t)\n"
	"(roletype guest_r guest_t)\n"
	"(roletype sysadm_r sysadm_t)\n"
	"(user user_u)\n"
	"(user guest_u)\n"
	"(user root)\n"
	"(userrole user_u user_r)\n"
	"(userrole user_u guest_r)\n"
	"(userrole guest_u guest_r)\n"
	"(userrole root sysadm_r)\n"
	"(userlevel user_u (s0))\n"
	"(userrange user_u ((s0) (s0)))\n"
	"(userlevel guest_u (s0))\n"
	"(userrange guest_u ((s0) (s0)))\n"
	"(userlevel root (s0))\n"
	"(userrange root ((s0) (s0)))\n"
	"(sidcontext kernel (root sysadm_r sysadm_t ((s0) (s0))))\n"
	"(rolebounds user_r guest_r)\n"
	"(userbounds user_u guest_u)\n";

#define ROLE_VIOLATION "Role bounds violation, guest_r exceeds user_r\n"
#define USER_VIOLATION "User bounds violation, guest_u exceeds user_u\n"

static char errors[1024];

static void log_handler(__attribute__((unused)) int lvl, const char *msg)
{
	strncat(errors, msg, sizeof(errors) - strlen(errors) - 1);
}

int cil_policy_bounds_test_init(void)
{
	cil_set_log_handler(log_handler);
	return 0;
}

/* What the suites after this one get, as before this one */
static void stderr_log_handler(__attribute__((unused)) int lvl, const char *msg)
{
	fprintf(stderr, "%s", msg);
}

int cil_policy_bounds_test_cleanup(void)
{
	cil_set_log_handler(stderr_log_handler);
	return 0;
}

static cil_db_t *compile(const char *extra, int disable_neverallow)
{
	cil_db_t *db;

	cil_db_init(&db);
	cil_set_mls(db, mls);
	cil_set_disable_neverallow(db, disable_neverallow);

	CU_ASSERT_EQUAL_FATAL(cil_add_file(db, "base.cil", base_policy,
					   strlen(base_policy)),
			      SEPOL_OK);
	CU_ASSERT_EQUAL_FATAL(
		cil_add_file(db, "extra.cil", extra, strlen(extra)), SEPOL_OK);
	CU_ASSERT_EQUAL_FATAL(cil_compile(db), SEPOL_OK);

	return db;
}

/*
 * policy.conf has no statement for the bounds of a role or of a user, so
 * that the policy.conf of a policy that breaks them would be compiled
 * without a message. It is written exactly when the binary policy can be
 * built from the same CIL.
 */
static void check(const char *extra, int disable_neverallow, int expect_ok,
		  const char *expect_error)
{
	cil_db_t *db;
	sepol_policydb_t *pdb = NULL;
	char *conf = NULL;
	size_t len = 0;
	FILE *out;
	int rc;

	db = compile(extra, disable_neverallow);
	errors[0] = '\0';
	rc = cil_build_policydb(db, &pdb);
	CU_ASSERT_EQUAL(rc == SEPOL_OK, expect_ok);
	sepol_policydb_free(pdb);
	cil_db_destroy(&db);

	db = compile(extra, disable_neverallow);
	out = open_memstream(&conf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	errors[0] = '\0';
	cil_write_policy_conf(out, db);
	CU_ASSERT_EQUAL_FATAL(fclose(out), 0);
	if (expect_ok) {
		CU_ASSERT_PTR_NOT_NULL(
			strstr(conf, "role guest_r types { guest_t"));
		CU_ASSERT_PTR_NOT_NULL(strstr(conf, "user guest_u roles"));
	} else {
		/* refused before anything was written */
		CU_ASSERT_EQUAL(len, 0);
		CU_ASSERT_PTR_NOT_NULL(strstr(errors, expect_error));
	}
	free(conf);
	cil_db_destroy(&db);
}

static void test_cil_policy_bounds_kept(void)
{
	check("", 0, 1, NULL);
	/* every user has object_r */
	check("(userrole guest_u object_r)", 0, 1, NULL);
	/* the parent has the type or the role as well */
	check("(roletype user_r sysadm_t) (roletype guest_r sysadm_t)", 0, 1,
	      NULL);
	check("(userrole user_u sysadm_r) (userrole guest_u sysadm_r)", 0, 1,
	      NULL);
}

static void test_cil_policy_bounds_role(void)
{
	check("(roletype guest_r sysadm_t)", 0, 0, ROLE_VIOLATION);
	check("(typeattribute a) (typeattributeset a (sysadm_t))"
	      "(roletype guest_r a)",
	      0, 0, ROLE_VIOLATION);
	/* a parent without a type */
	check("(role none_r) (role some_r) (roletype some_r guest_t)"
	      "(rolebounds none_r some_r)",
	      0, 0, "Role bounds violation, some_r exceeds none_r\n");
}

static void test_cil_policy_bounds_user(void)
{
	check("(userrole guest_u sysadm_r)", 0, 0, USER_VIOLATION);
	check("(roleattribute a) (roleattributeset a (sysadm_r))"
	      "(userrole guest_u a)",
	      0, 0, USER_VIOLATION);
}

static void test_cil_policy_bounds_both(void)
{
	check("(roletype guest_r sysadm_t) (userrole guest_u sysadm_r)", 0, 0,
	      ROLE_VIOLATION USER_VIOLATION);
}

/* As for a binary policy, the checks can be turned off. */
static void test_cil_policy_bounds_not_checked(void)
{
	check("(roletype guest_r sysadm_t) (userrole guest_u sysadm_r)", 1, 1,
	      NULL);
}

int cil_policy_bounds_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_policy_bounds_kept",
				test_cil_policy_bounds_kept)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_bounds_role",
				test_cil_policy_bounds_role)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_bounds_user",
				test_cil_policy_bounds_user)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_bounds_both",
				test_cil_policy_bounds_both)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_bounds_not_checked",
				test_cil_policy_bounds_not_checked)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
