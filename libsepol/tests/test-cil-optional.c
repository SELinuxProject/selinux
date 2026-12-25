#include "test-cil-optional.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/hashtab.h>

#include <stdbool.h>
#include <string.h>

extern int mls;

static const char base[] = "(class file (read write))\n"
			   "(classorder (file))\n"
			   "(sid kernel)\n"
			   "(sidorder (kernel))\n"
			   "(category c0)\n"
			   "(categoryorder (c0))\n"
			   "(sensitivity s0)\n"
			   "(sensitivityorder (s0))\n"
			   "(user u)\n"
			   "(role r)\n"
			   "(userrole u r)\n"
			   "(userlevel u (s0))\n"
			   "(userrange u ((s0) (s0)))\n"
			   "(type kernel_t)\n"
			   "(roletype r kernel_t)\n"
			   "(sidcontext kernel (u r kernel_t ((s0) (s0))))\n"
			   "(allow kernel_t self (file (read)))\n"
			   "(type app_t)\n"
			   "(type data_t)\n";

/* Each of these fails to resolve in a pass before in-statements are applied. */
#define BAD_TIF "(tunableif missing (true (allow app_t self (file (read)))))"
#define BAD_INHERIT "(blockinherit missing)"

/* The one rule whose presence in the binary policy is checked. */
#define RULE "(allow app_t data_t (file (read)))"

int cil_optional_test_init(void)
{
	return 0;
}

int cil_optional_test_cleanup(void)
{
	return 0;
}

/* Build a policy from base plus cil and tell whether it contains RULE. */
static bool has_rule(const char *cil)
{
	cil_db_t *db = NULL;
	sepol_policydb_t *sepol_db = NULL;
	const type_datum_t *stype, *ttype;
	const class_datum_t *tclass;
	avtab_key_t avkey;
	bool found;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "test.cil", cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_build_policydb(db, &sepol_db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	stype = hashtab_search(sepol_db->p.p_types.table, "app_t");
	CU_ASSERT_PTR_NOT_NULL_FATAL(stype);
	ttype = hashtab_search(sepol_db->p.p_types.table, "data_t");
	CU_ASSERT_PTR_NOT_NULL_FATAL(ttype);
	tclass = hashtab_search(sepol_db->p.p_classes.table, "file");
	CU_ASSERT_PTR_NOT_NULL_FATAL(tclass);

	avkey.source_type = stype->s.value;
	avkey.target_type = ttype->s.value;
	avkey.target_class = tclass->s.value;
	avkey.specified = AVTAB_ALLOWED;
	found = avtab_search(&sepol_db->p.te_avtab, &avkey) != NULL;

	sepol_policydb_free(sepol_db);
	cil_db_destroy(&db);

	return found;
}

/* Whatever an in-statement adds to a disabled optional is dropped with it. */
static void test_cil_optional_in_disabled(void)
{
	CU_ASSERT_FALSE(has_rule("(optional o " BAD_TIF ")\n"
				 "(in o " RULE ")\n"));
	CU_ASSERT_FALSE(has_rule("(optional o " BAD_TIF ")\n"
				 "(in after o " RULE ")\n"));
	CU_ASSERT_FALSE(has_rule("(optional o " BAD_INHERIT ")\n"
				 "(in after o " RULE ")\n"));
	CU_ASSERT_FALSE(has_rule("(optional o " BAD_INHERIT ")\n"
				 "(in after o (type x))\n"
				 "(optional p (roletype r x) " RULE ")\n"));
	CU_ASSERT_FALSE(has_rule("(optional o " BAD_TIF ")\n"
				 "(in o (optional p))\n"
				 "(in p " RULE ")\n"));
}

/* A disabled optional stays disabled when it is copied somewhere else. */
static void test_cil_optional_in_disabled_copy(void)
{
	CU_ASSERT_FALSE(has_rule("(block t\n"
				 "  (blockabstract t)\n"
				 "  (optional o " BAD_INHERIT "))\n"
				 "(block b (blockinherit t))\n"
				 "(in after b.o " RULE ")\n"));
	CU_ASSERT_FALSE(has_rule("(block b)\n"
				 "(in b (optional o " BAD_TIF "))\n"
				 "(in b.o " RULE ")\n"));
	CU_ASSERT_FALSE(has_rule("(macro m () (optional o " BAD_TIF "))\n"
				 "(in after m.o " RULE ")\n"
				 "(call m)\n"));
}

/* Disabling one optional does not affect another one of the same name. */
static void test_cil_optional_in_same_name(void)
{
	CU_ASSERT_TRUE(has_rule("(optional o " BAD_TIF ")\n"
				"(optional o " RULE ")\n"));
	CU_ASSERT_TRUE(has_rule("(optional p\n"
				"  (optional o " BAD_TIF ")\n"
				"  " BAD_INHERIT ")\n"
				"(optional o)\n"
				"(in after o " RULE ")\n"));
	CU_ASSERT_FALSE(has_rule("(block b\n"
				 "  (optional p\n"
				 "    (optional o)\n"
				 "    " BAD_INHERIT "))\n"
				 "(in b (optional o " BAD_TIF "))\n"
				 "(in after b.o " RULE ")\n"));
}

/* An optional without statements is enabled and can be added to. */
static void test_cil_optional_in_empty(void)
{
	CU_ASSERT_TRUE(has_rule("(optional o)\n"
				"(in o " RULE ")\n"));
	CU_ASSERT_TRUE(has_rule("(optional o)\n"
				"(in after o " RULE ")\n"));
}

int cil_optional_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_optional_in_disabled",
				test_cil_optional_in_disabled)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_optional_in_disabled_copy",
				test_cil_optional_in_disabled_copy)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_optional_in_same_name",
				test_cil_optional_in_same_name)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_optional_in_empty",
				test_cil_optional_in_empty)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
