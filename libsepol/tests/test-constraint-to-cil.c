#include "test-constraint-to-cil.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/kernel_to_cil.h>
#include <sepol/module_to_cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/hashtab.h>
#include <sepol/policydb/link.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

static const char *const operands[] = { "u1", "u2", "u3", "r1", "r2",
					"r3", "t1", "t2", "t3", "l1",
					"l2", "h1", "h2" };

int constraint_to_cil_test_init(void)
{
	return 0;
}

int constraint_to_cil_test_cleanup(void)
{
	return 0;
}

static void save_key(hashtab_key_t key,
		     hashtab_datum_t datum __attribute__((unused)), void *args)
{
	*(hashtab_key_t *)args = key;
}

/*
 * The key string is overwritten where it is, since the value-to-name tables
 * of the policy hold the same pointer.
 */
static void rename_key(hashtab_t table, const char *from, const char *to)
{
	hashtab_datum_t datum;
	hashtab_key_t key = NULL;

	CU_ASSERT_FATAL(strlen(to) <= strlen(from));

	datum = hashtab_search(table, from);
	CU_ASSERT_PTR_NOT_NULL_FATAL(datum);
	CU_ASSERT_FATAL(hashtab_remove(table, (hashtab_key_t)from, save_key,
				       &key) == SEPOL_OK);
	strcpy(key, to);
	CU_ASSERT_FATAL(hashtab_insert(table, key, datum) == SEPOL_OK);
}

/*
 * Load the base module and give the user, the role and the type that its
 * constraints compare with the given name. Only CIL can declare an
 * identifier spelled like a constraint operand; the policy language used
 * for the test policy rejects it, hence the renaming after the load.
 */
static void load_base(policydb_t *p, const char *name)
{
	if (test_load_policy(p, POLICY_BASE, mls, "test-constraint-to-cil",
			     "single-name.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	/* A base module has no name when it is read from a binary file. */
	free(p->name);
	p->name = NULL;

	rename_key(p->p_users.table, "named_user", name);
	rename_key(p->p_users_scope.table, "named_user", name);
	rename_key(p->p_roles.table, "named_role", name);
	rename_key(p->p_roles_scope.table, "named_role", name);
	rename_key(p->p_types.table, "named_type", name);
	rename_key(p->p_types_scope.table, "named_type", name);
}

/* Count the comparisons whose set of names is exactly { name }. */
static int count_name(policydb_t *p, const constraint_node_t *cons,
		      const char *name)
{
	const constraint_expr_t *expr;
	const symtab_datum_t *datum;
	int count = 0, sym;

	for (; cons; cons = cons->next) {
		for (expr = cons->expr; expr; expr = expr->next) {
			if (expr->expr_type != CEXPR_NAMES)
				continue;

			if (expr->attr & CEXPR_USER)
				sym = SYM_USERS;
			else if (expr->attr & CEXPR_ROLE)
				sym = SYM_ROLES;
			else
				sym = SYM_TYPES;
			datum = hashtab_search(p->symtab[sym].table, name);
			CU_ASSERT_PTR_NOT_NULL_FATAL(datum);

			if (ebitmap_cardinality(&expr->names) == 1 &&
			    ebitmap_get_bit(&expr->names, datum->value - 1))
				count++;
		}
	}

	return count;
}

/*
 * Compile the written CIL again. A name such as t2 that is not in a list is
 * taken for the operand, and then the policy is either refused or no longer
 * has the comparison with the name.
 */
static void check_cil(const char *cil, size_t len, const char *name)
{
	cil_db_t *db = NULL;
	sepol_policydb_t *sepol_db = NULL;
	const class_datum_t *tclass;
	int rc;

	cil_db_init(&db);

	rc = cil_add_file(db, "policy.cil", cil, len);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_build_policydb(db, &sepol_db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	tclass = hashtab_search(sepol_db->p.p_classes.table, "process");
	CU_ASSERT_PTR_NOT_NULL_FATAL(tclass);
	CU_ASSERT_EQUAL(count_name(&sepol_db->p, tclass->constraints, name),
			mls ? 7 : 6);
	CU_ASSERT_EQUAL(count_name(&sepol_db->p, tclass->validatetrans, name),
			mls ? 7 : 6);

	sepol_policydb_free(sepol_db);
	cil_db_destroy(&db);
}

static void test_kernel(const char *name)
{
	policydb_t basemod, expanded;
	char *buf = NULL;
	size_t len = 0;
	FILE *out;

	load_base(&basemod, name);

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &basemod, &expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(sepol_kernel_policydb_to_cil(out, &expanded) == 0);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	check_cil(buf, len, name);

	free(buf);
	policydb_destroy(&basemod);
	policydb_destroy(&expanded);
}

static void test_module(const char *name)
{
	policydb_t basemod;
	char *buf = NULL;
	size_t len = 0;
	FILE *out;

	load_base(&basemod, name);

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(sepol_module_policydb_to_cil(out, &basemod, 0) == 0);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	check_cil(buf, len, name);

	free(buf);
	policydb_destroy(&basemod);
}

static void test_constraint_to_cil_kernel(void)
{
	size_t i;

	test_kernel("other_name");
	for (i = 0; i < sizeof(operands) / sizeof(*operands); i++)
		test_kernel(operands[i]);
}

static void test_constraint_to_cil_module(void)
{
	size_t i;

	test_module("other_name");
	for (i = 0; i < sizeof(operands) / sizeof(*operands); i++)
		test_module(operands[i]);
}

int constraint_to_cil_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "constraint_to_cil_kernel",
				test_constraint_to_cil_kernel)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "constraint_to_cil_module",
				test_constraint_to_cil_module)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
