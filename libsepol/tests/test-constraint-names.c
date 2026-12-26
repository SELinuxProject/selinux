#include "test-constraint-names.h"

#include "helpers.h"

#include <sepol/kernel_to_cil.h>
#include <sepol/kernel_to_conf.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

static policydb_t basemod, expanded;

int constraint_names_test_init(void)
{
	if (test_load_policy(&basemod, POLICY_BASE, mls,
			     "test-constraint-names", "expandattr.conf"))
		return -1;

	if (link_modules(NULL, &basemod, NULL, 0, 0)) {
		fprintf(stderr, "link modules failed\n");
		goto err_base;
	}

	if (policydb_init(&expanded)) {
		fprintf(stderr, "out of memory!\n");
		goto err_base;
	}

	if (expand_module(NULL, &basemod, &expanded, 0, 0)) {
		fprintf(stderr, "expand modules failed\n");
		policydb_destroy(&expanded);
		goto err_base;
	}

	return 0;

err_base:
	policydb_destroy(&basemod);
	return -1;
}

int constraint_names_test_cleanup(void)
{
	policydb_destroy(&basemod);
	policydb_destroy(&expanded);
	return 0;
}

/*
 * An attribute marked "expandattribute ... true" has no types left in the
 * kernel policy, so a constraint naming it has to be written with the types
 * that are enforced. Writing the attribute would constrain an empty set once
 * the output is compiled again.
 */
static void test_constraint_names_to_cil(void)
{
	char *buf = NULL;
	size_t len = 0;
	FILE *out;

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(sepol_kernel_policydb_to_cil(out, &expanded) == 0);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	CU_ASSERT_PTR_NULL(strstr(buf, "(typeattributeset exp_attr "));
	CU_ASSERT_PTR_NULL(strstr(buf, "t1 exp_attr"));
	CU_ASSERT_PTR_NULL(strstr(buf, "t3 exp_attr"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "(neq t1 (exp_a exp_b))"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "(eq t3 (exp_a exp_b))"));
	if (mls) {
		CU_ASSERT_PTR_NOT_NULL(strstr(buf, "(neq t2 (exp_a exp_b))"));
		CU_ASSERT_PTR_NOT_NULL(strstr(buf, "(eq t1 (exp_a exp_b))"));
	}

	/* attributes that still denote the enforced types keep their name */
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "(eq t1 kept_attr)"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "(eq t2 empty_attr)"));

	free(buf);
}

static void test_constraint_names_to_conf(void)
{
	char *buf = NULL;
	size_t len = 0;
	FILE *out;

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(sepol_kernel_policydb_to_conf(out, &expanded) == 0);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	CU_ASSERT_PTR_NULL(strstr(buf, "typeattribute exp_a "));
	CU_ASSERT_PTR_NULL(strstr(buf, "= exp_attr"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "t1 != { exp_a exp_b }"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "t3 == { exp_a exp_b }"));
	if (mls) {
		CU_ASSERT_PTR_NOT_NULL(strstr(buf, "t2 != { exp_a exp_b }"));
		CU_ASSERT_PTR_NOT_NULL(strstr(buf, "t1 == { exp_a exp_b }"));
	}

	/* attributes that still denote the enforced types keep their name */
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "t1 == kept_attr"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "t2 == empty_attr"));

	free(buf);
}

int constraint_names_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "constraint_names_to_cil",
				test_constraint_names_to_cil)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "constraint_names_to_conf",
				test_constraint_names_to_conf)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
