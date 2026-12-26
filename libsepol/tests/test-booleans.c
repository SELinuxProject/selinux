#include "test-booleans.h"

#include "helpers.h"

#include <sepol/booleans.h>
#include <sepol/policydb.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>

#include <stdlib.h>

extern int mls;

struct bool_iterate_arg {
	const char *name;
	unsigned int count;
};

int booleans_test_init(void)
{
	return 0;
}

int booleans_test_cleanup(void)
{
	return 0;
}

static void bool_destroy(hashtab_key_t key, hashtab_datum_t datum,
			 void *args __attribute__((unused)))
{
	free(key);
	free(datum);
}

static int bool_iterate_handler(const sepol_bool_t *boolean, void *varg)
{
	struct bool_iterate_arg *arg = varg;

	CU_ASSERT_STRING_EQUAL(sepol_bool_get_name(boolean), arg->name);
	arg->count++;
	return 0;
}

/*
 * A binary policy may leave a boolean value below nprim without a boolean;
 * policydb_validate() accepts such gaps.  sepol_bool_iterate() must skip them
 * and sepol_bool_count() must report the number of booleans iterated over.
 */
static void test_booleans_value_gap(void)
{
	policydb_t basemod, expanded;
	sepol_policydb_t *policy = NULL;
	struct bool_iterate_arg arg = { NULL, 0 };
	unsigned int count = 0;
	void *image = NULL;
	size_t len = 0;
	char *name;
	int rc;

	if (test_load_policy(&basemod, POLICY_BASE, mls, "test-booleans",
			     "bool-gap.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &basemod, &expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	CU_ASSERT_EQUAL_FATAL(expanded.p_bools.nprim, 2);

	/* Drop the boolean with value 1, but keep nprim at 2 */
	name = expanded.p_bool_val_to_name[0];
	arg.name = expanded.p_bool_val_to_name[1];
	rc = hashtab_remove(expanded.p_bools.table, name, bool_destroy, NULL);
	CU_ASSERT_FATAL(rc == 0);
	expanded.p_bool_val_to_name[0] = NULL;
	expanded.bool_val_to_struct[0] = NULL;

	/* Write the policy and read it back as a binary policy with a gap */
	CU_ASSERT_FATAL(policydb_to_image(NULL, &expanded, &image, &len) == 0);
	CU_ASSERT_FATAL(sepol_policydb_create(&policy) == 0);
	rc = sepol_policydb_from_image(NULL, image, len, policy);
	CU_ASSERT_FATAL(rc == 0);
	CU_ASSERT_EQUAL(policy->p.p_bools.nprim, 2);

	CU_ASSERT(sepol_bool_count(NULL, policy, &count) == 0);
	CU_ASSERT_EQUAL(count, 1);

	rc = sepol_bool_iterate(NULL, policy, bool_iterate_handler, &arg);
	CU_ASSERT(rc == 0);
	CU_ASSERT_EQUAL(arg.count, 1);

	sepol_policydb_free(policy);
	free(image);
	policydb_destroy(&basemod);
	policydb_destroy(&expanded);
}

int booleans_add_tests(CU_pSuite suite)
{
	if (NULL ==
	    CU_add_test(suite, "booleans_value_gap", test_booleans_value_gap)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
