#include "test-cil-tunableif.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include <string.h>

extern int mls;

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
			   "(tunable a true)\n";

/* Tunable declared ahead of a nested tunableif. */
static const char before[] = "(tunableif a\n"
			     "  (true\n"
			     "    (tunable c true)\n"
			     "    (tunableif a (true (type t)))))\n";

/* Tunable declared once a nested tunableif has ended. */
static const char after[] = "(tunableif a\n"
			    "  (true\n"
			    "    (tunableif a (true (type t)))\n"
			    "    (tunable c true)))\n";

/* Same as above, but in the false branch, which is not taken. */
static const char after_false[] = "(tunableif a\n"
				  "  (true (type t))\n"
				  "  (false\n"
				  "    (tunableif a (true (type t)))\n"
				  "    (tunable c true)))\n";

/* A block sits between the outer tunableif and the nested one. */
static const char after_block[] = "(tunableif a\n"
				  "  (true\n"
				  "    (block b\n"
				  "      (tunableif a (true (type t)))\n"
				  "      (tunable c true))))\n";

/* Tunable declared once the outermost tunableif has ended. */
static const char outside[] = "(tunableif a\n"
			      "  (true\n"
			      "    (tunableif a (true (type t)))))\n"
			      "(tunable c true)\n";

int cil_tunableif_test_init(void)
{
	return 0;
}

int cil_tunableif_test_cleanup(void)
{
	return 0;
}

static int compile(const char *name, const char *cil)
{
	cil_db_t *db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, name, cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);

	cil_db_destroy(&db);

	return rc;
}

/* No tunable may be declared below a tunableif, at any depth. */
static void test_cil_tunableif_tunable_inside(void)
{
	CU_ASSERT_NOT_EQUAL(compile("before.cil", before), SEPOL_OK);
	CU_ASSERT_NOT_EQUAL(compile("after.cil", after), SEPOL_OK);
	CU_ASSERT_NOT_EQUAL(compile("after_false.cil", after_false), SEPOL_OK);
	CU_ASSERT_NOT_EQUAL(compile("after_block.cil", after_block), SEPOL_OK);
}

static void test_cil_tunableif_tunable_outside(void)
{
	CU_ASSERT_EQUAL(compile("outside.cil", outside), SEPOL_OK);
}

int cil_tunableif_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_tunableif_tunable_inside",
				test_cil_tunableif_tunable_inside)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_tunableif_tunable_outside",
				test_cil_tunableif_tunable_outside)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
