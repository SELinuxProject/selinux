#include "test-linker-bounds.h"

#include "helpers.h"

#include <stdlib.h>
#include <string.h>

#include <sepol/policydb/avrule_block.h>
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

static void destroy_local_type(hashtab_key_t key, hashtab_datum_t datum,
			       void *args __attribute__((unused)))
{
	free(key);
	type_datum_destroy(datum);
	free(datum);
}

/*
 * A module that checkmodule compiled before it resolved the alias itself
 * has, for a typebounds statement in an optional block that names the
 * child by an alias, an entry of that block with the name of the alias
 * and the value of the type. Linking must not take the alias for the type
 * in the other blocks of the module, which do not require the alias: a
 * block whose requirements are met stays enabled and its rules keep the
 * type.
 */
static void test_linker_bounds_alias_optional(void)
{
	policydb_t base, mod;
	policydb_t *mods[] = { &mod };
	avrule_block_t *block;
	avrule_decl_t *decl = NULL;
	type_datum_t *type, *local;
	char *name;

	if (test_load_policy(&base, POLICY_BASE, mls, "test-linker-bounds",
			     "base.conf"))
		CU_FAIL_FATAL("Failed to load base policy");
	if (test_load_policy(&mod, POLICY_MOD, mls, "test-linker-bounds",
			     "alias-optional-module.conf"))
		CU_FAIL_FATAL("Failed to load module");

	/* give the entry of the block with the bounds the name of the alias */
	type = NULL;
	for (block = mod.global; block != NULL && type == NULL;
	     block = block->next) {
		decl = block->branch_list;
		type = hashtab_search(decl->p_types.table, "sys_isid");
	}
	CU_ASSERT_PTR_NOT_NULL_FATAL(type);
	CU_ASSERT_NOT_EQUAL_FATAL(type->bounds, 0);
	local = calloc(1, sizeof(*local));
	name = strdup("bounds_shared_a");
	CU_ASSERT_FATAL(local != NULL && name != NULL);
	local->s.value = type->s.value;
	local->primary = type->primary;
	local->flavor = type->flavor;
	local->flags = type->flags;
	local->bounds = type->bounds;
	CU_ASSERT_EQUAL_FATAL(hashtab_remove(decl->p_types.table,
					     (hashtab_key_t) "sys_isid",
					     destroy_local_type, NULL),
			      0);
	CU_ASSERT_EQUAL_FATAL(hashtab_insert(decl->p_types.table, name, local),
			      0);

	CU_ASSERT_EQUAL_FATAL(link_modules(NULL, &base, mods, 1, 0), 0);

	decl = test_find_decl_by_sym(&base, SYM_TYPES, "bounds_before_t");
	CU_ASSERT_PTR_NOT_NULL_FATAL(decl);
	CU_ASSERT_EQUAL(decl->enabled, 1);

	decl = test_find_decl_by_sym(&base, SYM_TYPES, "bounds_shared_a");
	CU_ASSERT_PTR_NOT_NULL_FATAL(decl);
	CU_ASSERT_EQUAL(decl->enabled, 0);

	decl = test_find_decl_by_sym(&base, SYM_TYPES, "bounds_after_t");
	CU_ASSERT_PTR_NOT_NULL_FATAL(decl);
	CU_ASSERT_EQUAL(decl->enabled, 1);

	/* the rule of the last block is one for the type */
	type = hashtab_search(base.p_types.table, "sys_isid");
	CU_ASSERT_PTR_NOT_NULL_FATAL(type);
	CU_ASSERT_PTR_NOT_NULL_FATAL(decl->avrules);
	CU_ASSERT(ebitmap_get_bit(&decl->avrules->stypes.types,
				  type->s.value - 1));

	policydb_destroy(&base);
	policydb_destroy(&mod);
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
	if (NULL == CU_add_test(suite, "linker_bounds_alias_optional",
				test_linker_bounds_alias_optional)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
