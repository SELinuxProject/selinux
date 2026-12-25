#include "test-cil-binary.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/conditional.h>
#include <sepol/policydb/policydb.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ARRAY_SIZE(a) (sizeof(a) / sizeof(*a))

extern int mls;

static char messages[4096];

static void log_handler(int lvl __attribute__((unused)), const char *msg)
{
	size_t used = strlen(messages);

	snprintf(messages + used, sizeof(messages) - used, "%s", msg);
}

int cil_binary_test_init(void)
{
	cil_set_log_handler(log_handler);
	return 0;
}

int cil_binary_test_cleanup(void)
{
	return 0;
}

/*
 * Build a policy with a type rule of the given kind for (a_t, a_t, dir) in
 * the true branch of a conditional and two in its false branch, the second
 * one written with "self" and resulting in false_result.
 * Returns NULL if the binary policy cannot be built.
 */
static sepol_policydb_t *build_cond_type_rules(const char *kind,
					       const char *false_result)
{
	char text[1024];
	cil_db_t *db;
	sepol_policydb_t *pdb = NULL;
	int n;

	n = snprintf(text, sizeof(text),
		     "(class dir (read)) (classorder (dir)) "
		     "(sid kernel) (sidorder (kernel)) "
		     "(sensitivity s0) (sensitivityorder (s0)) "
		     "(user u) (role r) "
		     "(type a_t) (type x_t) (type y_t) (type z_t) "
		     "(userrole u r) (roletype r a_t) "
		     "(userlevel u (s0)) (userrange u ((s0) (s0))) "
		     "(sidcontext kernel (u r a_t ((s0) (s0)))) "
		     "(allow a_t self (dir (read))) "
		     "(boolean b false) "
		     "(booleanif b "
		     "(true (%s a_t a_t dir x_t)) "
		     "(false (%s a_t a_t dir y_t) (%s a_t self dir %s)))",
		     kind, kind, kind, false_result);
	CU_ASSERT_FATAL(n > 0 && (size_t)n < sizeof(text));

	messages[0] = '\0';
	cil_db_init(&db);
	cil_set_mls(db, mls);
	CU_ASSERT_FATAL(cil_add_file(db, "cond-type-rule.cil", text, n) == 0);
	CU_ASSERT_FATAL(cil_compile(db) == 0);
	if (cil_build_policydb(db, &pdb) != 0)
		pdb = NULL;
	cil_db_destroy(&db);

	return pdb;
}

static const char *const type_rule_kinds[] = { "typetransition", "typechange",
					       "typemember" };

/*
 * A type rule repeated in one branch of a conditional is added once, also
 * when the other branch has a rule for the same source, target and class.
 * Otherwise the policy is written but cannot be read back.
 */
static void test_cil_binary_cond_type_rule_duplicate(void)
{
	sepol_policydb_t *pdb;
	const cond_node_t *cond;
	const type_datum_t *y;
	void *image;
	size_t len, i;
	int rc;

	for (i = 0; i < ARRAY_SIZE(type_rule_kinds); i++) {
		pdb = build_cond_type_rules(type_rule_kinds[i], "y_t");
		CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);

		cond = pdb->p.cond_list;
		CU_ASSERT_PTR_NOT_NULL_FATAL(cond);
		CU_ASSERT_PTR_NULL(cond->next);
		CU_ASSERT_PTR_NOT_NULL_FATAL(cond->true_list);
		CU_ASSERT_PTR_NULL(cond->true_list->next);
		CU_ASSERT_PTR_NOT_NULL_FATAL(cond->false_list);
		CU_ASSERT_PTR_NULL(cond->false_list->next);

		y = hashtab_search(pdb->p.p_types.table, "y_t");
		CU_ASSERT_PTR_NOT_NULL_FATAL(y);
		CU_ASSERT_EQUAL(cond->false_list->node->datum.data, y->s.value);

		/* sepol_policydb_to_image() reads back the image it wrote */
		image = NULL;
		rc = sepol_policydb_to_image(NULL, pdb, &image, &len);
		CU_ASSERT_EQUAL(rc, 0);
		free(image);

		sepol_policydb_free(pdb);
	}
}

/*
 * Two type rules with different results in one branch of a conditional
 * conflict, also when the other branch has a rule for the same source,
 * target and class.
 */
static void test_cil_binary_cond_type_rule_conflict(void)
{
	static const char expected[] =
		"Conflicting type rules (scontext=a_t tcontext=a_t tclass=dir result=z_t), existing=y_t\n";
	sepol_policydb_t *pdb;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(type_rule_kinds); i++) {
		pdb = build_cond_type_rules(type_rule_kinds[i], "z_t");
		CU_ASSERT_PTR_NULL(pdb);
		CU_ASSERT_PTR_NOT_NULL(strstr(messages, expected));

		sepol_policydb_free(pdb);
	}
}

int cil_binary_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_binary_cond_type_rule_duplicate",
				test_cil_binary_cond_type_rule_duplicate)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_binary_cond_type_rule_conflict",
				test_cil_binary_cond_type_rule_conflict)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
