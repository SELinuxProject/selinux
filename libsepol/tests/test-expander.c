/*
 * Authors: Chad Sellers <csellers@tresys.com>
 *          Joshua Brindle <jbrindle@tresys.com>
 *
 * Copyright (C) 2006 Tresys Technology, LLC
 *
 *  This library is free software; you can redistribute it and/or
 *  modify it under the terms of the GNU Lesser General Public
 *  License as published by the Free Software Foundation; either
 *  version 2.1 of the License, or (at your option) any later version.
 *
 *  This library is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 *  Lesser General Public License for more details.
 *
 *  You should have received a copy of the GNU Lesser General Public
 *  License along with this library; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
 */

/* This is where the expander tests should go, including:
 * - check role, type, bool, user mapping
 * - add symbols declared in enabled optionals
 * - do not add symbols declared in disabled optionals
 * - add rules from enabled optionals
 * - do not add rules from disabled optionals
 * - verify attribute mapping

 * - check conditional expressions for correct mapping
 */

#include "test-expander.h"
#include "parse_util.h"
#include "helpers.h"
#include "test-common.h"
#include "test-expander-users.h"
#include "test-expander-roles.h"
#include "test-expander-role-attrs.h"
#include "test-expander-cond-terule.h"
#include "test-expander-attr-map.h"
#include "test-expander-alias.h"
#include "test-expander-tunables.h"
#include "test-expander-nested-attr.h"
#include "test-expander-neverallowxperm.h"

#include <sepol/policydb/policydb.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>
#include <sepol/policydb/conditional.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

policydb_t role_expanded;
policydb_t user_expanded;
policydb_t base_expanded2;
static policydb_t basemod;
static policydb_t basemod2;
static policydb_t mod2;
static policydb_t base_expanded;
static policydb_t base_only_mod;
static policydb_t base_only_expanded;
static policydb_t role_basemod;
static policydb_t role_mod;
static policydb_t user_basemod;
static policydb_t user_mod;
static policydb_t alias_basemod;
static policydb_t alias_mod;
static policydb_t alias_expanded;
static uint32_t *typemap;
extern int mls;

/* Takes base, some number of modules, links them, and expands them
   reads source from myfiles array, which has the base string followed by
   each module string */
static int expander_policy_init(policydb_t *mybase, int num_modules,
				policydb_t **mymodules, policydb_t *myexpanded,
				const char *const *myfiles)
{
	char *filename[num_modules + 1];
	int i;

	for (i = 0; i < num_modules + 1; i++) {
		filename[i] = calloc(PATH_MAX, sizeof(char));
		if (snprintf(filename[i], PATH_MAX,
			     "policies/test-expander/%s%s", myfiles[i],
			     mls ? ".mls" : ".std") < 0)
			return -1;
	}

	if (policydb_init(mybase)) {
		fprintf(stderr, "out of memory!\n");
		return -1;
	}

	for (i = 0; i < num_modules; i++) {
		if (policydb_init(mymodules[i])) {
			fprintf(stderr, "out of memory!\n");
			return -1;
		}
	}

	if (policydb_init(myexpanded)) {
		fprintf(stderr, "out of memory!\n");
		return -1;
	}

	mybase->policy_type = POLICY_BASE;
	mybase->mls = mls;

	if (read_source_policy(mybase, filename[0], myfiles[0])) {
		fprintf(stderr, "read source policy failed %s\n", filename[0]);
		return -1;
	}

	for (i = 1; i < num_modules + 1; i++) {
		mymodules[i - 1]->policy_type = POLICY_MOD;
		mymodules[i - 1]->mls = mls;
		if (read_source_policy(mymodules[i - 1], filename[i],
				       myfiles[i])) {
			fprintf(stderr, "read source policy failed %s\n",
				filename[i]);
			return -1;
		}
	}

	if (link_modules(NULL, mybase, mymodules, num_modules, 0)) {
		fprintf(stderr, "link modules failed\n");
		return -1;
	}

	if (expand_module(NULL, mybase, myexpanded, 0, 0)) {
		fprintf(stderr, "expand modules failed\n");
		return -1;
	}

	for (i = 0; i < num_modules + 1; i++) {
		free(filename[i]);
	}
	return 0;
}

int expander_test_init(void)
{
	const char *small_base_file = "small-base.conf";
	const char *base_only_file = "base-base-only.conf";
	int rc;
	policydb_t *mymod2;
	const char *files2[] = { "small-base.conf", "module.conf" };
	const char *role_files[] = { "role-base.conf", "role-module.conf" };
	const char *user_files[] = { "user-base.conf", "user-module.conf" };
	const char *alias_files[] = { "alias-base.conf", "alias-module.conf" };

	rc = expander_policy_init(&basemod, 0, NULL, &base_expanded,
				  &small_base_file);
	if (rc != 0)
		return rc;

	mymod2 = &mod2;
	rc = expander_policy_init(&basemod2, 1, &mymod2, &base_expanded2,
				  files2);
	if (rc != 0)
		return rc;

	rc = expander_policy_init(&base_only_mod, 0, NULL, &base_only_expanded,
				  &base_only_file);
	if (rc != 0)
		return rc;

	mymod2 = &role_mod;
	rc = expander_policy_init(&role_basemod, 1, &mymod2, &role_expanded,
				  role_files);
	if (rc != 0)
		return rc;

	/* Just init the base for now, until we figure out how to separate out
	   mls and non-mls tests since users can't be used in mls module */
	mymod2 = &user_mod;
	rc = expander_policy_init(&user_basemod, 0, NULL, &user_expanded,
				  user_files);
	if (rc != 0)
		return rc;

	mymod2 = &alias_mod;
	rc = expander_policy_init(&alias_basemod, 1, &mymod2, &alias_expanded,
				  alias_files);
	if (rc != 0)
		return rc;

	return 0;
}

int expander_test_cleanup(void)
{
	policydb_destroy(&basemod);
	policydb_destroy(&base_expanded);
	policydb_destroy(&basemod2);
	policydb_destroy(&base_expanded2);
	policydb_destroy(&mod2);
	policydb_destroy(&base_only_mod);
	policydb_destroy(&base_only_expanded);
	policydb_destroy(&role_basemod);
	policydb_destroy(&role_expanded);
	policydb_destroy(&role_mod);
	policydb_destroy(&user_basemod);
	policydb_destroy(&user_expanded);
	policydb_destroy(&user_mod);
	policydb_destroy(&alias_basemod);
	policydb_destroy(&alias_expanded);
	policydb_destroy(&alias_mod);
	free(typemap);

	return 0;
}

static void test_expander_indexes(void)
{
	test_policydb_indexes(&base_expanded);
}

static void test_expander_alias(void)
{
	test_alias_datum(&alias_expanded, "alias_check_1_a", "alias_check_1_t",
			 1, 0);
	test_alias_datum(&alias_expanded, "alias_check_2_a", "alias_check_2_t",
			 1, 0);
	test_alias_datum(&alias_expanded, "alias_check_3_a", "alias_check_3_t",
			 1, 0);
}

/*
 * A role's negset ebitmap is read straight from the policy file and is not
 * bounded against the declared type count, so type_set_expand() must reject a
 * bit that falls outside the type_val_to_struct mapping rather than read past
 * its end.
 */
static void test_expander_negset_bounds(void)
{
	policydb_t p;
	type_datum_t type0;
	type_set_t set;
	ebitmap_t result;
	int rc;

	memset(&p, 0, sizeof(p));
	p.p_types.nprim = 1;
	p.type_val_to_struct =
		calloc(p.p_types.nprim, sizeof(*p.type_val_to_struct));
	CU_ASSERT_PTR_NOT_NULL_FATAL(p.type_val_to_struct);

	type_datum_init(&type0);
	type0.flavor = TYPE_TYPE;
	p.type_val_to_struct[0] = &type0;

	type_set_init(&set);
	/* one past the last valid type value */
	rc = ebitmap_set_bit(&set.negset, p.p_types.nprim, 1);
	CU_ASSERT_FATAL(rc == 0);

	/* must fail cleanly instead of indexing type_val_to_struct OOB */
	rc = type_set_expand(&set, &result, &p, 1);
	CU_ASSERT(rc < 0);

	ebitmap_destroy(&result);
	type_set_destroy(&set);
	free(p.type_val_to_struct);
}

static uint32_t terule_dup_value(const policydb_t *p, int symtab,
				 const char *name)
{
	const symtab_datum_t *datum =
		hashtab_search(p->symtab[symtab].table, name);

	CU_ASSERT_PTR_NOT_NULL_FATAL(datum);
	return datum->value;
}

/*
 * A type rule naming several classes must expand every class even when its
 * mapping for an earlier class duplicates an existing rule in the same scope.
 */
static void test_expander_terule_multiclass_duplicate(void)
{
	policydb_t dup_basemod, expanded;
	avtab_key_t key;
	const avtab_datum_t *datum;
	uint32_t new_type;

	if (test_load_policy(&dup_basemod, POLICY_BASE, mls, "test-expander",
			     "terule-dup-base.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &dup_basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &dup_basemod, &expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	new_type = terule_dup_value(&expanded, SYM_TYPES, "dup_new_t");

	key.source_type = terule_dup_value(&expanded, SYM_TYPES, "dup_src_t");
	key.target_type = terule_dup_value(&expanded, SYM_TYPES, "dup_tgt_t");
	key.specified = AVTAB_TRANSITION;

	key.target_class = terule_dup_value(&expanded, SYM_CLASSES, "dir");
	datum = avtab_search(&expanded.te_avtab, &key);
	CU_ASSERT_PTR_NOT_NULL(datum);
	if (datum)
		CU_ASSERT_EQUAL(datum->data, new_type);

	key.target_class = terule_dup_value(&expanded, SYM_CLASSES, "file");
	datum = avtab_search(&expanded.te_avtab, &key);
	CU_ASSERT_PTR_NOT_NULL(datum);
	if (datum)
		CU_ASSERT_EQUAL(datum->data, new_type);

	policydb_destroy(&dup_basemod);
	policydb_destroy(&expanded);
}

int expander_add_tests(CU_pSuite suite)
{
	if (NULL ==
	    CU_add_test(suite, "expander_indexes", test_expander_indexes)) {
		CU_cleanup_registry();
		return CU_get_error();
	}

	if (NULL == CU_add_test(suite, "expander_attr_mapping",
				test_expander_attr_mapping)) {
		CU_cleanup_registry();
		return CU_get_error();
	}

	if (NULL == CU_add_test(suite, "expander_role_mapping",
				test_expander_role_mapping)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "expander_user_mapping",
				test_expander_user_mapping)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "expander_alias", test_expander_alias)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "expander_negset_bounds",
				test_expander_negset_bounds)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "expander_terule_multiclass_duplicate",
				test_expander_terule_multiclass_duplicate)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "expander_alias_optional",
				test_expander_alias_optional)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "expander_tunables_base_intact",
				test_expander_tunables_base_intact)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (!CU_add_test(suite, "expander_tunable_assertions",
			 test_expander_tunable_assertions)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (!CU_add_test(suite, "expander_nested_attr",
			 test_expander_nested_attr)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (!CU_add_test(suite, "expander_nested_role_attr",
			 test_expander_nested_role_attr)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (!CU_add_test(suite, "expander_cond_terule_conflict",
			 test_expander_cond_terule_conflict)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (!CU_add_test(suite, "expander_cond_terule_duplicate",
			 test_expander_cond_terule_duplicate)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "expander_neverallowxperm",
				test_expander_neverallowxperm)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
