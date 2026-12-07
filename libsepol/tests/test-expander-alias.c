#include "test-expander-alias.h"
#include "test-common.h"
#include "helpers.h"

#include <sepol/policydb/policydb.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>
#include <CUnit/Basic.h>
#include <stdlib.h>

extern int mls;

/*
 * An alias is only expanded if the block declaring it is enabled, like a
 * type. This has to hold for the aliases of the base, which share the value
 * of their primary, as well as for the ones that have a value of their own:
 * those required before their declaration and those of a linked module.
 */
void test_expander_alias_optional(void)
{
	const char *const enabled[] = { "alias_opt_enabled_a",
					"alias_opt_late_enabled_a",
					"alias_opt_mod_global_a",
					"alias_opt_mod_enabled_a" };
	const char *const disabled[] = { "alias_opt_gone_t",
					 "alias_opt_disabled_a",
					 "alias_opt_late_disabled_a",
					 "alias_opt_mod_disabled_a",
					 "alias_opt_promotion_skipped_t" };
	policydb_t base, mod, expanded;
	policydb_t *mods[] = { &mod };
	const type_datum_t *type;
	unsigned int i;
	void *image;
	size_t len;
	int rc;

	if (test_load_policy(&base, POLICY_BASE, mls, "test-expander",
			     "alias-optional-base.conf"))
		CU_FAIL_FATAL("Failed to load base policy");

	if (test_load_policy(&mod, POLICY_MOD, mls, "test-expander",
			     "alias-optional-module.conf"))
		CU_FAIL_FATAL("Failed to load module");

	/* Exercise the scope order seen by a linker reading a binary module. */
	CU_ASSERT_FATAL(policydb_to_image(NULL, &mod, &image, &len) == 0);
	policydb_destroy(&mod);
	CU_ASSERT_FATAL(policydb_init(&mod) == 0);
	rc = policydb_from_image(NULL, image, len, &mod);
	free(image);
	CU_ASSERT_FATAL(rc == 0);

	if (link_modules(NULL, &base, mods, 1, 0))
		CU_FAIL_FATAL("Failed to link module");

	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &base, &expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	for (i = 0; i < sizeof(enabled) / sizeof(enabled[0]); i++)
		test_alias_datum(&expanded, enabled[i], "alias_opt_t", 1, 0);

	for (i = 0; i < sizeof(disabled) / sizeof(disabled[0]); i++) {
		type = hashtab_search(expanded.p_types.table, disabled[i]);
		CU_ASSERT_PTR_NULL(type);
	}

	policydb_destroy(&base);
	policydb_destroy(&mod);
	policydb_destroy(&expanded);
}
