#include "test-permissive.h"

#include "helpers.h"

#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>

extern int mls;

int permissive_test_init(void)
{
	return 0;
}

int permissive_test_cleanup(void)
{
	return 0;
}

static void check_flags(const policydb_t *p, const char *name, int expected)
{
	const type_datum_t *type = hashtab_search(p->p_types.table, name);

	CU_ASSERT_PTR_NOT_NULL_FATAL(type);
	CU_ASSERT_EQUAL(ebitmap_get_bit(&p->permissive_map, type->s.value),
			expected);
	CU_ASSERT_EQUAL(ebitmap_get_bit(&p->neveraudit_map, type->s.value),
			expected);
}

/*
 * A permissive or neveraudit statement takes effect outside of an optional
 * block and in an enabled one, but not in a disabled one, whether it is in
 * the base or in a module that is linked into it.
 */
static void test_permissive_optional(void)
{
	policydb_t base, mod, expanded;
	policydb_t *mods[] = { &mod };

	if (test_load_policy(&base, POLICY_BASE, mls, "test-permissive",
			     "base.conf"))
		CU_FAIL_FATAL("Failed to load base policy");
	if (test_load_policy(&mod, POLICY_MOD, mls, "test-permissive",
			     "module.conf"))
		CU_FAIL_FATAL("Failed to load module");
	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	CU_ASSERT_FATAL(link_modules(NULL, &base, mods, 1, 0) == 0);
	CU_ASSERT_FATAL(expand_module(NULL, &base, &expanded, 0, 0) == 0);

	check_flags(&expanded, "sys_isid", 0);
	check_flags(&expanded, "base_global_t", 1);
	check_flags(&expanded, "base_enabled_t", 1);
	check_flags(&expanded, "base_disabled_t", 0);
	check_flags(&expanded, "mod_global_t", 1);
	check_flags(&expanded, "mod_decl_t", 1);
	check_flags(&expanded, "mod_enabled_t", 1);
	check_flags(&expanded, "mod_disabled_t", 0);

	policydb_destroy(&expanded);
	policydb_destroy(&mod);
	policydb_destroy(&base);
}

int permissive_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "permissive_optional",
				test_permissive_optional)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
