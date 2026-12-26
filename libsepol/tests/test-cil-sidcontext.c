#include "test-cil-sidcontext.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/hashtab.h>

#include <string.h>

extern int mls;

/* The sidorder below numbers kernel 1 and security 2. */
#define SECURITY_SID 2

static const char base[] = "(class file (read))\n"
			   "(classorder (file))\n"
			   "(sid kernel)\n"
			   "(sid security)\n"
			   "(sidorder (kernel security))\n"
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
			   "(type security_t)\n"
			   "(roletype r security_t)\n"
			   "(context ctx (u r security_t ((s0) (s0))))\n"
			   "(allow kernel_t security_t (file (read)))\n";

/* Control: a statement at top level is resolved in place, never copied. */
static const char global[] = "(sidcontext security ctx)\n";

static const char macro[] = "(macro m ()\n"
			    "  (sidcontext security ctx))\n"
			    "(call m)\n";

/* The context is written out and its type is a parameter of the macro. */
static const char macro_arg[] = "(macro m ((type t))\n"
				"  (sidcontext security (u r t ((s0) (s0)))))\n"
				"(call m (security_t))\n";

static const char in_before[] = "(block b)\n"
				"(in b\n"
				"  (sidcontext security ctx))\n";

static const char in_after[] = "(block b)\n"
			       "(in after b\n"
			       "  (sidcontext security ctx))\n";

static const char blockinherit[] = "(block t\n"
				   "  (blockabstract t)\n"
				   "  (sidcontext security ctx))\n"
				   "(block b\n"
				   "  (blockinherit t))\n";

static const char tunableif[] = "(tunable tun true)\n"
				"(tunableif tun\n"
				"  (true\n"
				"    (sidcontext security ctx)))\n";

int cil_sidcontext_test_init(void)
{
	return 0;
}

int cil_sidcontext_test_cleanup(void)
{
	return 0;
}

/*
 * A SID without a context is only left out of the policy, so a successful
 * compile proves nothing: the security SID must end up with type security_t.
 */
static void test_sidcontext(const char *name, const char *cil)
{
	cil_db_t *db = NULL;
	sepol_policydb_t *sepol_db = NULL;
	const type_datum_t *type;
	const ocontext_t *ocon;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, name, cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_build_policydb(db, &sepol_db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	type = hashtab_search(sepol_db->p.p_types.table, "security_t");
	CU_ASSERT_PTR_NOT_NULL_FATAL(type);

	ocon = sepol_db->p.ocontexts[OCON_ISID];
	while (ocon && ocon->sid[0] != SECURITY_SID)
		ocon = ocon->next;
	CU_ASSERT_PTR_NOT_NULL_FATAL(ocon);
	CU_ASSERT_EQUAL(ocon->context[0].type, type->s.value);

	sepol_policydb_free(sepol_db);
	cil_db_destroy(&db);
}

static void test_cil_sidcontext_global(void)
{
	test_sidcontext("global.cil", global);
}

static void test_cil_sidcontext_macro(void)
{
	test_sidcontext("macro.cil", macro);
}

static void test_cil_sidcontext_macro_arg(void)
{
	test_sidcontext("macro_arg.cil", macro_arg);
}

static void test_cil_sidcontext_in_before(void)
{
	test_sidcontext("in_before.cil", in_before);
}

static void test_cil_sidcontext_in_after(void)
{
	test_sidcontext("in_after.cil", in_after);
}

static void test_cil_sidcontext_blockinherit(void)
{
	test_sidcontext("blockinherit.cil", blockinherit);
}

static void test_cil_sidcontext_tunableif(void)
{
	test_sidcontext("tunableif.cil", tunableif);
}

int cil_sidcontext_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_sidcontext_global",
				test_cil_sidcontext_global)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_sidcontext_macro",
				test_cil_sidcontext_macro)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_sidcontext_macro_arg",
				test_cil_sidcontext_macro_arg)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_sidcontext_in_before",
				test_cil_sidcontext_in_before)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_sidcontext_in_after",
				test_cil_sidcontext_in_after)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_sidcontext_blockinherit",
				test_cil_sidcontext_blockinherit)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_sidcontext_tunableif",
				test_cil_sidcontext_tunableif)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
