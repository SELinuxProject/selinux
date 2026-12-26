#include "test-expander-role-attrs.h"
#include "helpers.h"

#include <sepol/policydb/policydb.h>
#include <sepol/policydb/constraint.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>
#include <CUnit/Basic.h>

extern int mls;

static role_datum_t *find_role(policydb_t *p, const char *name)
{
	role_datum_t *role = hashtab_search(p->p_roles.table, name);

	CU_ASSERT_PTR_NOT_NULL_FATAL(role);
	return role;
}

/* Return the roles named by the first role constraint of a class. */
static ebitmap_t *find_constraint_roles(policydb_t *p, const char *class_name)
{
	class_datum_t *cladatum;
	constraint_node_t *node;
	constraint_expr_t *expr;

	cladatum = hashtab_search(p->p_classes.table, class_name);
	CU_ASSERT_PTR_NOT_NULL_FATAL(cladatum);
	for (node = cladatum->constraints; node; node = node->next) {
		for (expr = node->expr; expr; expr = expr->next) {
			if (expr->expr_type == CEXPR_NAMES &&
			    (expr->attr & CEXPR_ROLE))
				return &expr->names;
		}
	}
	CU_FAIL_FATAL("role constraint not found");
	return NULL;
}

/*
 * checkmodule links and expands a base module only to verify it and then
 * writes that base module. expand_module() must leave a role attribute that
 * is a member of another role attribute in place in the base, or else roles
 * that a module adds to the inner attribute never reach the outer one.
 */
void test_expander_nested_role_attr(void)
{
	policydb_t base, mod, verified, expanded;
	policydb_t *mods[] = { &mod };
	role_datum_t *outer, *inner, *base_role, *mod_role;
	ebitmap_t *names;

	if (test_load_policy(&base, POLICY_BASE, mls, "test-expander",
			     "role-attr-base.conf"))
		CU_FAIL_FATAL("Failed to load base policy");

	if (test_load_policy(&mod, POLICY_MOD, mls, "test-expander",
			     "role-attr-module.conf"))
		CU_FAIL_FATAL("Failed to load module policy");

	/* Verify the base on its own and discard the result. */
	if (link_modules(NULL, &base, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (policydb_init(&verified))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &base, &verified, 0, 0))
		CU_FAIL_FATAL("Failed to expand base module");

	policydb_destroy(&verified);

	outer = find_role(&base, "nested_outer_roles");
	inner = find_role(&base, "nested_inner_roles");
	base_role = find_role(&base, "nested_base_r");
	CU_ASSERT_EQUAL(ebitmap_cardinality(&outer->roles), 1);
	CU_ASSERT(ebitmap_get_bit(&outer->roles, inner->s.value - 1));
	CU_ASSERT(!ebitmap_get_bit(&outer->roles, base_role->s.value - 1));

	/* Now add a role to the inner attribute from a module. */
	if (link_modules(NULL, &base, mods, 1, 0))
		CU_FAIL_FATAL("Failed to link module");

	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &base, &expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	outer = find_role(&expanded, "nested_outer_roles");
	base_role = find_role(&expanded, "nested_base_r");
	mod_role = find_role(&expanded, "nested_mod_r");
	CU_ASSERT_EQUAL(ebitmap_cardinality(&outer->roles), 2);
	CU_ASSERT(ebitmap_get_bit(&outer->roles, base_role->s.value - 1));
	CU_ASSERT(ebitmap_get_bit(&outer->roles, mod_role->s.value - 1));

	names = find_constraint_roles(&expanded, "file");
	CU_ASSERT_EQUAL(ebitmap_cardinality(names), 2);
	CU_ASSERT(ebitmap_get_bit(names, base_role->s.value - 1));
	CU_ASSERT(ebitmap_get_bit(names, mod_role->s.value - 1));

	policydb_destroy(&base);
	policydb_destroy(&mod);
	policydb_destroy(&expanded);
}
