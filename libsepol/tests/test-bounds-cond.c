#include "test-bounds-cond.h"

#include "helpers.h"

#include <sepol/policydb/expand.h>
#include <sepol/policydb/hierarchy.h>
#include <sepol/policydb/link.h>
#include <sepol/policydb/util.h>

#include <stdlib.h>

extern int mls;

int bounds_cond_test_init(void)
{
	return 0;
}

int bounds_cond_test_cleanup(void)
{
	return 0;
}

/*
 * Check the rules of the bounded type child against those of its parent.
 * expected is the list of permissions on target that exceed the bounds, in
 * the format of sepol_av_to_string(), or NULL if the child stays within them.
 */
static void check_type_bounds(policydb_t *p, const char *child,
			      const char *target, const char *expected)
{
	type_datum_t *c = hashtab_search(p->p_types.table, child);
	type_datum_t *t = hashtab_search(p->p_types.table, target);
	avtab_ptr_t bad = NULL;
	int numbad = 0;
	char *perms;

	CU_ASSERT_PTR_NOT_NULL_FATAL(c);
	CU_ASSERT_PTR_NOT_NULL_FATAL(t);
	CU_ASSERT_FATAL(c->bounds != 0);

	CU_ASSERT_FATAL(bounds_check_type(NULL, p, c->s.value, c->bounds, &bad,
					  &numbad) == 0);

	if (!expected) {
		CU_ASSERT_EQUAL(numbad, 0);
		CU_ASSERT_PTR_NULL(bad);
	} else {
		CU_ASSERT_EQUAL(numbad, 1);
		CU_ASSERT_PTR_NOT_NULL_FATAL(bad);
		CU_ASSERT_PTR_NULL(bad->next);
		CU_ASSERT_EQUAL(bad->key.source_type, c->s.value);
		CU_ASSERT_EQUAL(bad->key.target_type, t->s.value);
		perms = sepol_av_to_string(p, bad->key.target_class,
					   bad->datum.data);
		CU_ASSERT_PTR_NOT_NULL_FATAL(perms);
		CU_ASSERT_STRING_EQUAL(perms, expected);
		free(perms);
	}

	bounds_destroy_bad(bad);
}

/*
 * Only the allow rules of the parent bound its child: conditional dontaudit,
 * auditallow and type rules of the parent must not be counted as permissions
 * granted to it.
 */
static void test_bounds_cond(void)
{
	policydb_t basemod, base_expanded;

	if (policydb_init(&base_expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (test_load_policy(&basemod, POLICY_BASE, mls, "test-bounds",
			     "policy_cond.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (expand_module(NULL, &basemod, &base_expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	check_type_bounds(&base_expanded, "test1_child_t", "test1_obj_t",
			  " open read");
	check_type_bounds(&base_expanded, "test2_child_t", "test2_obj_t",
			  " read");
	check_type_bounds(&base_expanded, "test3_child_t", "test3_obj_t",
			  " getattr ioctl open read write");
	check_type_bounds(&base_expanded, "test4_child_t", "test4_obj_t",
			  " open read");
	check_type_bounds(&base_expanded, "test5_child_t", "test5_obj_t", NULL);
	check_type_bounds(&base_expanded, "test6_child_t", "test6_obj_t", NULL);

	policydb_destroy(&basemod);
	policydb_destroy(&base_expanded);
}

int bounds_cond_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "bounds_cond", test_bounds_cond)) {
		CU_cleanup_registry();
		return CU_get_error();
	}

	return 0;
}
