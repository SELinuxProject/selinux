#include "test-optional-deps.h"

#include "helpers.h"

#include <sepol/policydb/avrule_block.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>

extern int mls;

int optional_deps_test_init(void)
{
	return 0;
}

int optional_deps_test_cleanup(void)
{
	return 0;
}

/* Each optional block of the policy declares one type of its own, which is
 * used here to find the block. */
static void check_block(policydb_t *base, const char *type, uint32_t enabled)
{
	avrule_decl_t *decl = test_find_decl_by_sym(base, SYM_TYPES, type);

	CU_ASSERT_PTR_NOT_NULL_FATAL(decl);
	CU_ASSERT_EQUAL(decl->enabled, enabled);
}

static int has_sym(const policydb_t *p, int sym, const char *name)
{
	return hashtab_search(p->symtab[sym].table, name) != NULL;
}

/*
 * An optional block that requires a role or user is listed in the scope of
 * that symbol next to the blocks declaring it. It must not satisfy its own
 * requirement: when the only declaration is in a disabled optional block, the
 * requiring block has to be disabled too, and neither its contents nor the
 * symbol may reach the kernel policy.
 */
static void test_optional_deps_roles_users(void)
{
	policydb_t base, expanded;

	if (test_load_policy(&base, POLICY_BASE, mls, "test-optional-deps",
			     "base.conf"))
		CU_FAIL_FATAL("Failed to load policy");
	CU_ASSERT_FATAL(link_modules(NULL, &base, NULL, 0, 0) == 0);

	check_block(&base, "disabled_t", 0);
	check_block(&base, "enabled_t", 1);

	/* only declared in the disabled block */
	CU_ASSERT_FALSE(is_id_enabled("disabled_r", &base, SYM_ROLES));
	CU_ASSERT_FALSE(is_id_enabled("disabled_attr_r", &base, SYM_ROLES));
	CU_ASSERT_FALSE(is_id_enabled("disabled_u", &base, SYM_USERS));
	check_block(&base, "req_role_first_t", 0);
	check_block(&base, "req_role_t", 0);
	check_block(&base, "req_attr_role_t", 0);
	check_block(&base, "req_user_t", 0);

	/* implicitly declared, without a bit in any declared bitmap */
	CU_ASSERT_TRUE(is_id_enabled(OBJECT_R, &base, SYM_ROLES));
	check_block(&base, "req_object_r_t", 1);

	/* declared in the global block and again in the disabled block */
	CU_ASSERT_TRUE(is_id_enabled("global_r", &base, SYM_ROLES));
	CU_ASSERT_TRUE(is_id_enabled("sys_u", &base, SYM_USERS));
	check_block(&base, "req_global_t", 1);

	/* only declared in an enabled optional block */
	CU_ASSERT_TRUE(is_id_enabled("enabled_r", &base, SYM_ROLES));
	CU_ASSERT_TRUE(is_id_enabled("enabled_u", &base, SYM_USERS));
	check_block(&base, "req_enabled_t", 1);

	CU_ASSERT_FATAL(policydb_init(&expanded) == 0);
	CU_ASSERT_FATAL(expand_module(NULL, &base, &expanded, 0, 0) == 0);

	CU_ASSERT_FALSE(has_sym(&expanded, SYM_ROLES, "disabled_r"));
	CU_ASSERT_FALSE(has_sym(&expanded, SYM_ROLES, "disabled_attr_r"));
	CU_ASSERT_FALSE(has_sym(&expanded, SYM_USERS, "disabled_u"));
	CU_ASSERT_FALSE(has_sym(&expanded, SYM_TYPES, "req_role_first_t"));
	CU_ASSERT_FALSE(has_sym(&expanded, SYM_TYPES, "req_role_t"));
	CU_ASSERT_FALSE(has_sym(&expanded, SYM_TYPES, "req_attr_role_t"));
	CU_ASSERT_FALSE(has_sym(&expanded, SYM_TYPES, "req_user_t"));

	CU_ASSERT_TRUE(has_sym(&expanded, SYM_ROLES, OBJECT_R));
	CU_ASSERT_TRUE(has_sym(&expanded, SYM_ROLES, "global_r"));
	CU_ASSERT_TRUE(has_sym(&expanded, SYM_ROLES, "enabled_r"));
	CU_ASSERT_TRUE(has_sym(&expanded, SYM_USERS, "sys_u"));
	CU_ASSERT_TRUE(has_sym(&expanded, SYM_USERS, "enabled_u"));
	CU_ASSERT_TRUE(has_sym(&expanded, SYM_TYPES, "req_object_r_t"));
	CU_ASSERT_TRUE(has_sym(&expanded, SYM_TYPES, "req_global_t"));
	CU_ASSERT_TRUE(has_sym(&expanded, SYM_TYPES, "req_enabled_t"));

	policydb_destroy(&expanded);
	policydb_destroy(&base);
}

int optional_deps_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "optional_deps_roles_users",
				test_optional_deps_roles_users)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
