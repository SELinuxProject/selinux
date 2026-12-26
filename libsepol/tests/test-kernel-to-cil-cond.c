#include "test-kernel-to-cil-cond.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/kernel_to_cil.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

int kernel_to_cil_cond_test_init(void)
{
	return 0;
}

int kernel_to_cil_cond_test_cleanup(void)
{
	return 0;
}

/*
 * A conditional whose only rule is on an empty type set is kept in the kernel
 * policy without any rule. CIL has no syntax for a booleanif without a true
 * or false block, so the CIL writer must leave such a conditional out; what
 * it writes has to be accepted by the CIL compiler.
 */
static void test_kernel_to_cil_empty_cond(void)
{
	policydb_t basemod, expanded;
	cond_node_t *cond;
	cil_db_t *db;
	char *buf = NULL;
	size_t len = 0;
	unsigned int empty = 0;
	FILE *out;

	if (test_load_policy(&basemod, POLICY_BASE, mls, "test-kernel-to-cil",
			     "empty-cond.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &basemod, &expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	for (cond = expanded.cond_list; cond != NULL; cond = cond->next) {
		if (cond->true_list == NULL && cond->false_list == NULL)
			empty++;
	}
	CU_ASSERT_EQUAL(empty, 1);

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(sepol_kernel_policydb_to_cil(out, &expanded) == 0);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	CU_ASSERT_PTR_NOT_NULL(
		strstr(buf, "(boolean empty_cond_bool false)\n"));
	CU_ASSERT_PTR_NULL(strstr(buf, "(booleanif empty_cond_bool"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "(booleanif used_cond_bool\n"));

	cil_db_init(&db);
	CU_ASSERT(cil_add_file(db, "empty-cond.cil", buf, len) == 0);
	CU_ASSERT(cil_compile(db) == 0);
	cil_db_destroy(&db);

	free(buf);
	policydb_destroy(&basemod);
	policydb_destroy(&expanded);
}

int kernel_to_cil_cond_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "kernel_to_cil_empty_cond",
				test_kernel_to_cil_empty_cond)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
