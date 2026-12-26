#include "test-linker-role-attrs.h"

#include "helpers.h"

#include <sepol/policydb/policydb.h>
#include <sepol/policydb/link.h>

extern int mls;

int linker_role_attrs_test_init(void)
{
	return 0;
}

int linker_role_attrs_test_cleanup(void)
{
	return 0;
}

static void load_policies(policydb_t *base, policydb_t *mod1, policydb_t *mod2,
			  const char *mod2_name)
{
	if (test_load_policy(base, POLICY_BASE, mls, "test-linker",
			     "role-attr-base.conf"))
		CU_FAIL_FATAL("Failed to load base policy");
	if (test_load_policy(mod1, POLICY_MOD, mls, "test-linker",
			     "role-attr-module1.conf"))
		CU_FAIL_FATAL("Failed to load module 1");
	if (test_load_policy(mod2, POLICY_MOD, mls, "test-linker", mod2_name))
		CU_FAIL_FATAL("Failed to load module 2");
}

/*
 * Unlike a regular role, a role attribute can't be declared more than once.
 * Two modules declaring a role attribute of the same name must make linking
 * fail instead of merging the two, which would apply the rules one module
 * wrote for its role attribute to the roles of the other module.
 */
static void test_linker_role_attr_dup_decl(void)
{
	policydb_t base, mod1, mod2;
	policydb_t *mods[] = { &mod1, &mod2 };

	load_policies(&base, &mod1, &mod2, "role-attr-module2.conf");

	CU_ASSERT(link_modules(NULL, &base, mods, 2, 0) != 0);

	policydb_destroy(&base);
	policydb_destroy(&mod1);
	policydb_destroy(&mod2);
}

/*
 * A module can still add roles to a role attribute declared by another
 * module by requiring it.
 */
static void test_linker_role_attr_require(void)
{
	policydb_t base, mod1, mod2;
	policydb_t *mods[] = { &mod1, &mod2 };
	const role_datum_t *attr, *role;

	load_policies(&base, &mod1, &mod2, "role-attr-module3.conf");

	CU_ASSERT_FATAL(link_modules(NULL, &base, mods, 2, 0) == 0);

	attr = hashtab_search(base.p_roles.table, "clash_roles");
	CU_ASSERT_PTR_NOT_NULL_FATAL(attr);
	CU_ASSERT_EQUAL(attr->flavor, ROLE_ATTRIB);

	role = hashtab_search(base.p_roles.table, "attr_1_r");
	CU_ASSERT_PTR_NOT_NULL_FATAL(role);
	CU_ASSERT(ebitmap_get_bit(&attr->roles, role->s.value - 1));

	role = hashtab_search(base.p_roles.table, "attr_2_r");
	CU_ASSERT_PTR_NOT_NULL_FATAL(role);
	CU_ASSERT(ebitmap_get_bit(&attr->roles, role->s.value - 1));

	policydb_destroy(&base);
	policydb_destroy(&mod1);
	policydb_destroy(&mod2);
}

int linker_role_attrs_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "linker_role_attr_dup_decl",
				test_linker_role_attr_dup_decl)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "linker_role_attr_require",
				test_linker_role_attr_require)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
