#include "test-cil-filecon-any.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include <string.h>

#define ARRAY_SIZE(a) (sizeof(a) / sizeof(*a))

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
			   "(type a_t)\n"
			   "(roletype r a_t)\n"
			   "(type b_t)\n"
			   "(roletype r b_t)\n"
			   "(context a (u r a_t ((s0) (s0))))\n"
			   "(context b (u r b_t ((s0) (s0))))\n"
			   "(sidcontext kernel a)\n"
			   "(allow a_t b_t (file (read)))\n";

static const char *const conflicting[] = {
	"(filecon \"/etc/app\" any a)\n"
	"(filecon \"/etc/app\" file b)\n",

	"(filecon \"/etc/app\" symlink b)\n"
	"(filecon \"/etc/app\" any a)\n",

	"(filecon \"/etc/app(/.*)?\" any a)\n"
	"(filecon \"/etc/app(/.*)?\" dir b)\n",

	/* both rules give the same context */
	"(filecon \"/etc/app\" any a)\n"
	"(filecon \"/etc/app\" file a)\n",

	/* the any rule has an empty context */
	"(filecon \"/etc/app\" any ())\n"
	"(filecon \"/etc/app\" file a)\n",

	/* the two rules are not neighbours once sorted */
	"(filecon \"/etc/aaa\" any a)\n"
	"(filecon \"/etc/bbb\" any a)\n"
	"(filecon \"/etc/ccc\" file a)\n"
	"(filecon \"/etc/aaa\" dir b)\n",

	/* the path comes in as a macro argument */
	"(macro label ((string path))\n"
	"  (filecon path file b))\n"
	"(call label (\"/etc/app\"))\n"
	"(filecon \"/etc/app\" any a)\n",

	/* ROLE alone does not make a path a template */
	"(filecon \"/tmp/app-ROLE\" any a)\n"
	"(filecon \"/tmp/app-ROLE\" file b)\n",
};

static const char *const allowed[] = {
	"(filecon \"/etc/app\" file a)\n"
	"(filecon \"/etc/app\" dir b)\n",

	"(filecon \"/etc/aaa\" any a)\n"
	"(filecon \"/etc/bbb\" file b)\n",

	/* libsemanage keeps templates out of file_contexts */
	"(filecon \"HOME_DIR/app\" any a)\n"
	"(filecon \"HOME_DIR/app\" file b)\n",

	"(filecon \"HOME_ROOT/app\" any a)\n"
	"(filecon \"HOME_ROOT/app\" file b)\n",

	"(filecon \"/run/user/%{USERID}/app\" any a)\n"
	"(filecon \"/run/user/%{USERID}/app\" file b)\n",
};

int cil_filecon_any_test_init(void)
{
	return 0;
}

int cil_filecon_any_test_cleanup(void)
{
	return 0;
}

static int compile(const char *cil, int multiple_decls)
{
	cil_db_t *db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);
	cil_set_multiple_decls(db, multiple_decls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "filecon.cil", cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);

	cil_db_destroy(&db);

	return rc;
}

static void test_cil_filecon_any_conflicting(void)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(conflicting); i++) {
		CU_ASSERT_EQUAL(compile(conflicting[i], 0), SEPOL_ERR);
		CU_ASSERT_EQUAL(compile(conflicting[i], 1), SEPOL_ERR);
	}
}

static void test_cil_filecon_any_allowed(void)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(allowed); i++) {
		CU_ASSERT_EQUAL(compile(allowed[i], 0), SEPOL_OK);
		CU_ASSERT_EQUAL(compile(allowed[i], 1), SEPOL_OK);
	}
}

int cil_filecon_any_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_filecon_any_conflicting",
				test_cil_filecon_any_conflicting)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_filecon_any_allowed",
				test_cil_filecon_any_allowed)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
