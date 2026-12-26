#include "test-expander-cond-terule.h"

#include "helpers.h"

#include <sepol/debug.h>
#include <sepol/handle.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/conditional.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>

#include <CUnit/Basic.h>

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

extern int mls;

static const char cond_terule_conflict_msg[] =
	"conflicting TE rule for (cond_src_t, cond_tgt_t:file):  old was cond_true_t, new is cond_clash_t";

__attribute__((format(printf, 3, 4))) static void
cond_terule_msg_handler(void *varg,
			sepol_handle_t *handle __attribute__((unused)),
			const char *fmt, ...)
{
	int *conflicts = varg;
	char buf[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);

	if (!strcmp(buf, cond_terule_conflict_msg))
		(*conflicts)++;
}

static int cond_terule_expand(sepol_handle_t *handle, policydb_t *base,
			      policydb_t *expanded, const char *policy_name)
{
	if (test_load_policy(base, POLICY_BASE, mls, "test-expander",
			     policy_name))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, base, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (policydb_init(expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	return expand_module(handle, base, expanded, 0, 0);
}

/*
 * Check that a branch of a conditional holds exactly one type rule and that
 * it results in the named type.
 */
static void cond_terule_check_branch(const policydb_t *p,
				     const cond_av_list_t *list,
				     const char *name)
{
	const type_datum_t *type = hashtab_search(p->p_types.table, name);

	CU_ASSERT_PTR_NOT_NULL_FATAL(type);
	CU_ASSERT_PTR_NOT_NULL_FATAL(list);
	CU_ASSERT_PTR_NULL(list->next);
	CU_ASSERT(list->node->key.specified & AVTAB_TRANSITION);
	CU_ASSERT_EQUAL(list->node->datum.data, type->s.value);
}

/*
 * Two type rules with the same key and different result types in the same
 * branch of a conditional conflict. The conflict must also be found when the
 * other branch of that conditional has a type rule for the key, which is the
 * one the lookup of the key returns first.
 */
void test_expander_cond_terule_conflict(void)
{
	policydb_t base, expanded;
	sepol_handle_t *handle;
	int conflicts = 0;
	int rc;

	handle = sepol_handle_create();
	CU_ASSERT_PTR_NOT_NULL_FATAL(handle);
	sepol_msg_set_callback(handle, cond_terule_msg_handler, &conflicts);

	rc = cond_terule_expand(handle, &base, &expanded,
				"cond-terule-conflict-base.conf");
	CU_ASSERT(rc != 0);
	CU_ASSERT_EQUAL(conflicts, 1);

	sepol_handle_destroy(handle);
	policydb_destroy(&base);
	policydb_destroy(&expanded);
}

/*
 * Repeating a type rule in the same branch of a conditional is no conflict,
 * also when the other branch of that conditional has a type rule for the key.
 */
void test_expander_cond_terule_duplicate(void)
{
	policydb_t base, expanded;
	const cond_node_t *cond;

	if (cond_terule_expand(NULL, &base, &expanded,
			       "cond-terule-dup-base.conf"))
		CU_FAIL_FATAL("Failed to expand policy");

	cond = expanded.cond_list;
	CU_ASSERT_PTR_NOT_NULL_FATAL(cond);
	CU_ASSERT_PTR_NULL(cond->next);
	cond_terule_check_branch(&expanded, cond->true_list, "cond_true_t");
	cond_terule_check_branch(&expanded, cond->false_list, "cond_false_t");

	policydb_destroy(&base);
	policydb_destroy(&expanded);
}
