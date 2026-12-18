#include "test-cil-declared-string.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/hashtab.h>

#include <string.h>

extern int mls;

/* The last statement hands the name down through two macros. */
static const char base[] = "(class file (read))\n"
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
			   "(type init_t)\n"
			   "(roletype r init_t)\n"
			   "(type tmp_t)\n"
			   "(roletype r tmp_t)\n"
			   "(type log_t)\n"
			   "(roletype r log_t)\n"
			   "(allow kernel_t tmp_t (file (read)))\n"
			   "(macro log_file ((type domain) (name fname))\n"
			   "  (typetransition domain tmp_t file fname log_t))\n"
			   "(macro init_log_file ((name fname))\n"
			   "  (call log_file (init_t fname)))\n"
			   "(call init_log_file (\"log\"))\n";

/* The first statement with the name is in an optional that is disabled. */
static const char optional_typetransition[] =
	"(optional o\n"
	"  (typetransition kernel_t tmp_t file \"log\" log_t)\n"
	"  (call missing_macro))\n";

static const char optional_filecon[] = "(optional o\n"
				       "  (filecon \"log\" any ())\n"
				       "  (call missing_macro))\n";

static const char optional_call[] = "(optional o\n"
				    "  (call log_file (kernel_t \"log\"))\n"
				    "  (call missing_macro))\n";

/* The first statement with the name is moved by an in-statement. */
static const char in[] =
	"(block b)\n"
	"(in b\n"
	"  (typetransition kernel_t tmp_t file \"log\" log_t))\n";

/* The first statement with the name is in a tunableif. */
static const char tunableif[] =
	"(tunable t false)\n"
	"(tunableif t\n"
	"  (true\n"
	"    (typetransition kernel_t tmp_t file \"log\" log_t)))\n";

int cil_declared_string_test_init(void)
{
	return 0;
}

int cil_declared_string_test_cleanup(void)
{
	return 0;
}

/* Return whether source gets log_t for a file named log in tmp_t. */
static int has_log_transition(policydb_t *p, const char *source)
{
	const type_datum_t *stype, *ttype, *otype;
	const class_datum_t *tclass;
	const filename_trans_datum_t *datum;
	filename_trans_key_t key;
	char name[] = "log";

	stype = hashtab_search(p->p_types.table, source);
	CU_ASSERT_PTR_NOT_NULL_FATAL(stype);
	ttype = hashtab_search(p->p_types.table, "tmp_t");
	CU_ASSERT_PTR_NOT_NULL_FATAL(ttype);
	otype = hashtab_search(p->p_types.table, "log_t");
	CU_ASSERT_PTR_NOT_NULL_FATAL(otype);
	tclass = hashtab_search(p->p_classes.table, "file");
	CU_ASSERT_PTR_NOT_NULL_FATAL(tclass);

	key.ttype = ttype->s.value;
	key.tclass = tclass->s.value;
	key.name = name;
	for (datum = hashtab_search(p->filename_trans, (hashtab_key_t)&key);
	     datum; datum = datum->next) {
		if (datum->otype == otype->s.value &&
		    ebitmap_get_bit(&datum->stypes, stype->s.value - 1))
			return 1;
	}

	return 0;
}

/*
 * All statements with the same name share one datum, which outlives the
 * statement that had the name first. The statements here take that
 * statement away before the name is passed on as the argument of a call.
 */
static void test_first_use(const char *name, const char *cil, int kernel)
{
	cil_db_t *db = NULL;
	sepol_policydb_t *sepol_db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	/* the statement with the first use is read before the others */
	rc = cil_add_file(db, name, cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_build_policydb(db, &sepol_db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	CU_ASSERT_EQUAL(has_log_transition(&sepol_db->p, "init_t"), 1);
	CU_ASSERT_EQUAL(has_log_transition(&sepol_db->p, "kernel_t"), kernel);

	sepol_policydb_free(sepol_db);
	cil_db_destroy(&db);
}

static void test_cil_declared_string_optional_typetransition(void)
{
	test_first_use("optional.cil", optional_typetransition, 0);
}

static void test_cil_declared_string_optional_filecon(void)
{
	test_first_use("optional.cil", optional_filecon, 0);
}

static void test_cil_declared_string_optional_call(void)
{
	test_first_use("optional.cil", optional_call, 0);
}

static void test_cil_declared_string_in(void)
{
	test_first_use("in.cil", in, 1);
}

static void test_cil_declared_string_tunableif(void)
{
	test_first_use("tunableif.cil", tunableif, 0);
}

int cil_declared_string_add_tests(CU_pSuite suite)
{
	if (NULL ==
	    CU_add_test(suite, "cil_declared_string_optional_typetransition",
			test_cil_declared_string_optional_typetransition)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_declared_string_optional_filecon",
				test_cil_declared_string_optional_filecon)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_declared_string_optional_call",
				test_cil_declared_string_optional_call)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_declared_string_in",
				test_cil_declared_string_in)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_declared_string_tunableif",
				test_cil_declared_string_tunableif)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
