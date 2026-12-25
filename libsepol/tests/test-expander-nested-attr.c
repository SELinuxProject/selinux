#include "test-expander-nested-attr.h"
#include "test-common.h"
#include "helpers.h"

#include <sepol/policydb/policydb.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>
#include <CUnit/Basic.h>

extern int mls;

static type_datum_t *find_type(policydb_t *p, const char *name)
{
	type_datum_t *type = hashtab_search(p->p_types.table, name);

	CU_ASSERT_PTR_NOT_NULL_FATAL(type);
	return type;
}

/* Exactly the named types have to be set in the bitmap, and no other bit. */
static void check_types(policydb_t *p, const ebitmap_t *types,
			const char **names, unsigned int num)
{
	const type_datum_t *type;
	unsigned int i;

	CU_ASSERT_EQUAL(ebitmap_cardinality(types), num);
	for (i = 0; i < num; i++) {
		type = find_type(p, names[i]);
		CU_ASSERT(ebitmap_get_bit(types, type->s.value - 1));
	}
}

/* The cached types of a role: a base policy checks its contexts with them. */
static void check_role_cache(policydb_t *p, const char *name,
			     const char **types, unsigned int num)
{
	const role_datum_t *role = hashtab_search(p->p_roles.table, name);

	CU_ASSERT_PTR_NOT_NULL_FATAL(role);
	check_types(p, &role->cache, types, num);
}

/*
 * As long as a policy has not been expanded, attributes can be members of
 * attributes. A role must have the same types in the base policy as in the
 * kernel policy made from it, including when the role names or excludes an
 * attribute that gets part of its types from other attributes.
 */
void test_expander_nested_attr(void)
{
	const char *all[] = { "nest_outer_t", "nest_middle_t", "nest_inner_t",
			      "nest_both_t" };
	const char *no_type[] = { "nest_outer_t", "nest_middle_t",
				  "nest_both_t" };
	const char *no_attr[] = { "nest_outer_t" };
	const char *no_other[] = { "nest_outer_t", "nest_plain_t" };
	policydb_t base, expanded;
	type_datum_t *outer, *inner;
	type_set_t set;
	ebitmap_t types;
	int rc;

	if (test_load_policy(&base, POLICY_BASE, mls, "test-expander",
			     "nested-attr-base.conf"))
		CU_FAIL_FATAL("Failed to load base policy");

	check_role_cache(&base, "nest_all_r", all, 4);
	check_role_cache(&base, "nest_no_type_r", no_type, 3);
	check_role_cache(&base, "nest_no_attr_r", no_attr, 1);
	check_role_cache(&base, "nest_no_other_r", no_other, 2);

	if (link_modules(NULL, &base, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base policy");

	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &base, &expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	test_role_type_set(&expanded, "nest_all_r", NULL, all, 4, 0);
	test_role_type_set(&expanded, "nest_no_type_r", NULL, no_type, 3, 0);
	test_role_type_set(&expanded, "nest_no_attr_r", NULL, no_attr, 1, 0);
	test_role_type_set(&expanded, "nest_no_other_r", NULL, no_other, 2, 0);

	policydb_destroy(&expanded);

	/*
	 * Attributes that contain each other are an error that the expansion
	 * of the policy reports. Before that, expanding a type set that names
	 * one of them must still terminate.
	 */
	outer = find_type(&base, "nest_outer");
	inner = find_type(&base, "nest_inner");
	rc = ebitmap_set_bit(&inner->types, outer->s.value - 1, 1);
	CU_ASSERT_FATAL(rc == 0);

	type_set_init(&set);
	rc = ebitmap_set_bit(&set.types, inner->s.value - 1, 1);
	CU_ASSERT_FATAL(rc == 0);

	rc = type_set_expand(&set, &types, &base, 1);
	CU_ASSERT_FATAL(rc == 0);
	check_types(&base, &types, all, 4);
	ebitmap_destroy(&types);

	/* an attribute member just beyond the highest type value is refused */
	rc = ebitmap_set_bit(&outer->types, base.p_types.nprim, 1);
	CU_ASSERT_FATAL(rc == 0);

	rc = type_set_expand(&set, &types, &base, 1);
	CU_ASSERT(rc < 0);
	ebitmap_destroy(&types);

	type_set_destroy(&set);
	policydb_destroy(&base);
}
