#include "test-cil-order.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

#include <stdio.h>
#include <string.h>

#define ARRAY_SIZE(a) (sizeof(a) / sizeof(*a))

/* Each of a, b, c and d names a class, a SID, a category and a sensitivity. */
static const char base[] = "(class a (read))\n"
			   "(class b (read))\n"
			   "(class c (read))\n"
			   "(class d (read))\n"
			   "(sid a)\n"
			   "(sid b)\n"
			   "(sid c)\n"
			   "(sid d)\n"
			   "(category a)\n"
			   "(category b)\n"
			   "(category c)\n"
			   "(category d)\n"
			   "(sensitivity a)\n"
			   "(sensitivity b)\n"
			   "(sensitivity c)\n"
			   "(sensitivity d)\n"
			   "(user u)\n"
			   "(role r)\n"
			   "(type t)\n"
			   "(userrole u r)\n"
			   "(roletype r t)\n"
			   "(userlevel u (a))\n"
			   "(userrange u ((a) (a)))\n"
			   "(sidcontext a (u r t ((a) (a))))\n"
			   "(sidcontext b (u r t ((a) (a))))\n"
			   "(sidcontext c (u r t ((a) (a))))\n"
			   "(sidcontext d (u r t ((a) (a))))\n"
			   "(allow t self (a (read)))\n"
			   "(allow t self (b (read)))\n"
			   "(allow t self (c (read)))\n"
			   "(allow t self (d (read)))\n";

static const char *const names[] = { "a", "b", "c", "d" };

static const char *const keywords[] = { "classorder", "sidorder",
					"categoryorder", "sensitivityorder" };

/* The only order that satisfies each of these sets is a b c d. */
static const char *const complete[][3] = {
	{ "a b", "b c d", "a c" },
	{ "a b", "b c d", "a d" },
	{ "a b d", "b c", "c d" },
	{ "a b c d", "a d", "c" },
};

static const char *const invalid[][3] = {
	{ "a c", "b c", "c d" }, /* a or b first */
	{ "a b", "b c", "b d" }, /* c or d last */
	{ "a b d", "a c d", "a d" }, /* b or c second */
	{ "a b", "c d", "a" }, /* not connected */
	{ "a b c d", "c a", "d" }, /* conflict */
	{ "a b", "b c d", "d b" }, /* conflict */
	{ "a b c d", "b b", "c d" }, /* duplicate */
};

int cil_order_test_init(void)
{
	return 0;
}

int cil_order_test_cleanup(void)
{
	return 0;
}

static void add_order(cil_db_t *db, const char *keyword, const char *list)
{
	char cil[64];
	int rc;

	snprintf(cil, sizeof(cil), "(%s (%s))\n", keyword, list);
	rc = cil_add_file(db, "order.cil", cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
}

static void check_order(const policydb_t *p)
{
	const ocontext_t *isid;
	unsigned int i;

	CU_ASSERT_EQUAL_FATAL(p->p_classes.nprim, ARRAY_SIZE(names));
	CU_ASSERT_EQUAL_FATAL(p->p_cats.nprim, ARRAY_SIZE(names));
	CU_ASSERT_EQUAL_FATAL(p->p_levels.nprim, ARRAY_SIZE(names));

	isid = p->ocontexts[OCON_ISID];
	for (i = 0; i < ARRAY_SIZE(names); i++) {
		CU_ASSERT_STRING_EQUAL(p->p_class_val_to_name[i], names[i]);
		CU_ASSERT_STRING_EQUAL(p->p_cat_val_to_name[i], names[i]);
		CU_ASSERT_STRING_EQUAL(p->p_sens_val_to_name[i], names[i]);
		CU_ASSERT_PTR_NOT_NULL_FATAL(isid);
		CU_ASSERT_EQUAL(isid->sid[0], i + 1);
		CU_ASSERT_STRING_EQUAL(isid->u.name, names[i]);
		isid = isid->next;
	}
	CU_ASSERT_PTR_NULL(isid);
}

/*
 * Compile a policy in which the given keyword has the three lists as separate
 * statements, in this sequence, and every other keyword has one full statement.
 */
static void test_sequence(unsigned int keyword, const char *first,
			  const char *second, const char *third, int valid)
{
	cil_db_t *db = NULL;
	sepol_policydb_t *sepol_db = NULL;
	unsigned int i;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, 1);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	for (i = 0; i < ARRAY_SIZE(keywords); i++) {
		if (i != keyword)
			add_order(db, keywords[i], "a b c d");
	}
	add_order(db, keywords[keyword], first);
	add_order(db, keywords[keyword], second);
	add_order(db, keywords[keyword], third);

	rc = cil_compile(db);
	CU_ASSERT_EQUAL(rc == SEPOL_OK, valid);
	if (rc == SEPOL_OK && valid) {
		rc = cil_build_policydb(db, &sepol_db);
		CU_ASSERT_FATAL(rc == SEPOL_OK);
		check_order(&sepol_db->p);
		sepol_policydb_free(sepol_db);
	}

	cil_db_destroy(&db);
}

/* Whichever way the statements are sequenced, the outcome must be the same. */
static void test_all_sequences(const char *const lists[3], int valid)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(keywords); i++) {
		test_sequence(i, lists[0], lists[1], lists[2], valid);
		test_sequence(i, lists[0], lists[2], lists[1], valid);
		test_sequence(i, lists[1], lists[0], lists[2], valid);
		test_sequence(i, lists[1], lists[2], lists[0], valid);
		test_sequence(i, lists[2], lists[0], lists[1], valid);
		test_sequence(i, lists[2], lists[1], lists[0], valid);
	}
}

static void test_cil_order_complete(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(complete); i++)
		test_all_sequences(complete[i], 1);
}

static void test_cil_order_invalid(void)
{
	unsigned int i;

	/* Keep the errors that are expected here out of the output */
	cil_set_log_level(0);
	for (i = 0; i < ARRAY_SIZE(invalid); i++)
		test_all_sequences(invalid[i], 0);
	cil_set_log_level(CIL_ERR);
}

int cil_order_add_tests(CU_pSuite suite)
{
	if (NULL ==
	    CU_add_test(suite, "cil_order_complete", test_cil_order_complete)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL ==
	    CU_add_test(suite, "cil_order_invalid", test_cil_order_invalid)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
