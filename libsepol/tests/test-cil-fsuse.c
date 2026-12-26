#include "test-cil-fsuse.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include <stdio.h>
#include <string.h>

static const char base_policy[] =
	"(class file (read))\n"
	"(classorder (file))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(user u)\n"
	"(role r)\n"
	"(type t)\n"
	"(type tmpfs_t)\n"
	"(type other_t)\n"
	"(roletype r t)\n"
	"(roletype r tmpfs_t)\n"
	"(roletype r other_t)\n"
	"(userrole u r)\n"
	"(userlevel u (s0))\n"
	"(userrange u ((s0) (s0)))\n"
	"(sidcontext kernel (u r t ((s0) (s0))))\n"
	"(allow t self (file (read)))\n"
	"(context tmpfs_context (u r tmpfs_t ((s0) (s0))))\n"
	"(context other_context (u r other_t ((s0) (s0))))\n"
	"(fsuse trans tmpfs tmpfs_context)\n";

static int conflict_reported;

static void log_handler(__attribute__((unused)) int lvl, const char *msg)
{
	if (strstr(msg, "Found conflicting fsuse rules"))
		conflict_reported = 1;
}

int cil_fsuse_test_init(void)
{
	cil_set_log_handler(log_handler);
	cil_set_log_level(CIL_WARN);
	return 0;
}

/* What the suites after this one get, as before this one */
static void stderr_log_handler(__attribute__((unused)) int lvl, const char *msg)
{
	fprintf(stderr, "%s", msg);
}

int cil_fsuse_test_cleanup(void)
{
	cil_set_log_handler(stderr_log_handler);
	cil_set_log_level(CIL_ERR);
	return 0;
}

/*
 * Compile the base policy, which labels tmpfs with the trans behavior,
 * together with a module consisting of the given rule.
 */
static int compile_with_rule(int multiple_decls, const char *rule)
{
	cil_db_t *db;
	int rc;

	conflict_reported = 0;

	cil_db_init(&db);
	cil_set_multiple_decls(db, multiple_decls);

	rc = cil_add_file(db, "base.cil", base_policy, strlen(base_policy));
	CU_ASSERT_EQUAL_FATAL(rc, SEPOL_OK);
	rc = cil_add_file(db, "module.cil", rule, strlen(rule));
	CU_ASSERT_EQUAL_FATAL(rc, SEPOL_OK);

	rc = cil_compile(db);
	cil_db_destroy(&db);

	return rc;
}

static void test_cil_fsuse_other_filesystem(void)
{
	int rc;

	rc = compile_with_rule(0, "(fsuse xattr ext4 other_context)");
	CU_ASSERT_EQUAL(rc, SEPOL_OK);
	CU_ASSERT_FALSE(conflict_reported);
}

static void test_cil_fsuse_same_behavior(void)
{
	int rc;

	rc = compile_with_rule(0, "(fsuse trans tmpfs other_context)");
	CU_ASSERT_EQUAL(rc, SEPOL_ERR);
	CU_ASSERT_TRUE(conflict_reported);

	rc = compile_with_rule(0, "(fsuse trans tmpfs tmpfs_context)");
	CU_ASSERT_EQUAL(rc, SEPOL_ERR);
	CU_ASSERT_TRUE(conflict_reported);
}

/*
 * A filesystem has a single labeling behavior: a second rule for the same
 * filesystem is a conflict also when its behavior differs, whether or not
 * the context is the same.
 */
static void test_cil_fsuse_other_behavior(void)
{
	int rc;

	rc = compile_with_rule(0, "(fsuse xattr tmpfs other_context)");
	CU_ASSERT_EQUAL(rc, SEPOL_ERR);
	CU_ASSERT_TRUE(conflict_reported);

	rc = compile_with_rule(0, "(fsuse task tmpfs other_context)");
	CU_ASSERT_EQUAL(rc, SEPOL_ERR);
	CU_ASSERT_TRUE(conflict_reported);

	rc = compile_with_rule(0, "(fsuse xattr tmpfs tmpfs_context)");
	CU_ASSERT_EQUAL(rc, SEPOL_ERR);
	CU_ASSERT_TRUE(conflict_reported);
}

/* With multiple-decls only identical rules may be repeated. */
static void test_cil_fsuse_multiple_decls(void)
{
	int rc;

	rc = compile_with_rule(1, "(fsuse trans tmpfs tmpfs_context)");
	CU_ASSERT_EQUAL(rc, SEPOL_OK);
	CU_ASSERT_FALSE(conflict_reported);

	rc = compile_with_rule(1, "(fsuse trans tmpfs other_context)");
	CU_ASSERT_EQUAL(rc, SEPOL_ERR);
	CU_ASSERT_TRUE(conflict_reported);

	rc = compile_with_rule(1, "(fsuse xattr tmpfs other_context)");
	CU_ASSERT_EQUAL(rc, SEPOL_ERR);
	CU_ASSERT_TRUE(conflict_reported);

	rc = compile_with_rule(1, "(fsuse xattr tmpfs tmpfs_context)");
	CU_ASSERT_EQUAL(rc, SEPOL_ERR);
	CU_ASSERT_TRUE(conflict_reported);
}

int cil_fsuse_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_fsuse_other_filesystem",
				test_cil_fsuse_other_filesystem)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_fsuse_same_behavior",
				test_cil_fsuse_same_behavior)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_fsuse_other_behavior",
				test_cil_fsuse_other_behavior)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_fsuse_multiple_decls",
				test_cil_fsuse_multiple_decls)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
