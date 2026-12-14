#include "test-cond-normalize.h"

#include "helpers.h"

#include <sepol/policydb/avtab.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>

#include <stdio.h>

#define MAX_NOTS 8

extern int mls;

int cond_normalize_test_init(void)
{
	return 0;
}

int cond_normalize_test_cleanup(void)
{
	return 0;
}

static void check_rule(policydb_t *p, const char *src, const char *tgt,
		       int enabled)
{
	const type_datum_t *stype, *ttype;
	const class_datum_t *tclass;
	avtab_key_t key;
	avtab_ptr_t node;
	int actual;

	stype = hashtab_search(p->p_types.table, src);
	CU_ASSERT_PTR_NOT_NULL_FATAL(stype);
	ttype = hashtab_search(p->p_types.table, tgt);
	CU_ASSERT_PTR_NOT_NULL_FATAL(ttype);
	tclass = hashtab_search(p->p_classes.table, "file");
	CU_ASSERT_PTR_NOT_NULL_FATAL(tclass);

	key.source_type = stype->s.value;
	key.target_type = ttype->s.value;
	key.target_class = tclass->s.value;
	key.specified = AVTAB_ALLOWED;

	node = avtab_search_node(&p->te_cond_avtab, &key);
	CU_ASSERT_PTR_NOT_NULL_FATAL(node);

	actual = !!(node->key.specified & AVTAB_ENABLED);
	CU_ASSERT_EQUAL(actual, enabled);
	if (actual != enabled)
		fprintf(stderr, "allow %s %s:file read; is %s, expected %s\n",
			src, tgt, actual ? "enabled" : "disabled",
			enabled ? "enabled" : "disabled");
}

/*
 * A conditional expression is normalized several times on its way from the
 * source policy to the kernel policy, the last time on a copy that has no
 * rule lists. Each rule must stay in the branch it was written in, however
 * many NOTs enclose the expression.
 */
static void test_cond_normalize_nested_not(void)
{
	policydb_t basemod, expanded;
	char tgt[16];
	unsigned int nots;
	int odd;

	if (test_load_policy(&basemod, POLICY_BASE, mls, "test-cond-normalize",
			     "nested-not.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &basemod, &expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	for (nots = 0; nots <= MAX_NOTS; nots++) {
		odd = nots % 2;

		/* the boolean is false, an odd number of NOTs makes it true */
		snprintf(tgt, sizeof(tgt), "off%u_t", nots);
		check_rule(&expanded, "true_t", tgt, odd);
		check_rule(&expanded, "false_t", tgt, !odd);

		/* the boolean is true, an odd number of NOTs makes it false */
		snprintf(tgt, sizeof(tgt), "on%u_t", nots);
		check_rule(&expanded, "true_t", tgt, !odd);
		check_rule(&expanded, "false_t", tgt, odd);

		/* only an else branch: the compiler adds a NOT of its own */
		snprintf(tgt, sizeof(tgt), "else%u_t", nots);
		check_rule(&expanded, "false_t", tgt, !odd);
	}

	policydb_destroy(&basemod);
	policydb_destroy(&expanded);
}

int cond_normalize_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cond_normalize_nested_not",
				test_cond_normalize_nested_not)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
