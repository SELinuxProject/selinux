#include "test-linker-bounds.h"

#include "helpers.h"

#include <sepol/policydb/link.h>

extern int mls;

int linker_bounds_test_init(void)
{
	return 0;
}

int linker_bounds_test_cleanup(void)
{
	return 0;
}

/*
 * Link the module into the base policy and check that bounds_child_t is
 * bounded by bounds_parent_t afterwards. With on_alias, the module has
 * the bound in the entry of the alias of the child, which is where
 * checkmodule put the bound of a type that was named by an alias before
 * it resolved the alias itself.
 */
static void check_linked_bounds(const char *module, int on_alias)
{
	policydb_t base, mod;
	policydb_t *mods[] = { &mod };
	type_datum_t *parent, *child, *alias;

	if (test_load_policy(&base, POLICY_BASE, mls, "test-linker-bounds",
			     "base.conf"))
		CU_FAIL_FATAL("Failed to load base policy");
	if (test_load_policy(&mod, POLICY_MOD, mls, "test-linker-bounds",
			     module))
		CU_FAIL_FATAL("Failed to load module");

	if (on_alias) {
		child = hashtab_search(mod.p_types.table, "bounds_child_t");
		CU_ASSERT_PTR_NOT_NULL_FATAL(child);
		alias = hashtab_search(mod.p_types.table, "bounds_alias_t");
		CU_ASSERT_PTR_NOT_NULL_FATAL(alias);
		CU_ASSERT_NOT_EQUAL_FATAL(child->bounds, 0);
		alias->bounds = child->bounds;
		child->bounds = 0;
	}

	CU_ASSERT_EQUAL_FATAL(link_modules(NULL, &base, mods, 1, 0), 0);

	parent = hashtab_search(base.p_types.table, "bounds_parent_t");
	CU_ASSERT_PTR_NOT_NULL_FATAL(parent);
	child = hashtab_search(base.p_types.table, "bounds_child_t");
	CU_ASSERT_PTR_NOT_NULL_FATAL(child);

	CU_ASSERT_EQUAL(child->bounds, parent->s.value);

	policydb_destroy(&base);
	policydb_destroy(&mod);
}

/*
 * An alias that a module requires before it declares it has a value of
 * its own. A typebounds statement that names the parent by such an alias
 * is not lost when the module is linked.
 */
static void test_linker_bounds_alias_parent(void)
{
	check_linked_bounds("alias-parent-module.conf", 0);
}

/*
 * A typebounds statement that names the child by an alias bounds the
 * type of that alias, wherever the module has the bound.
 */
static void test_linker_bounds_alias_child(void)
{
	check_linked_bounds("alias-child-module.conf", 0);
	check_linked_bounds("alias-child-module.conf", 1);
}

int linker_bounds_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "linker_bounds_alias_parent",
				test_linker_bounds_alias_parent)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "linker_bounds_alias_child",
				test_linker_bounds_alias_child)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
