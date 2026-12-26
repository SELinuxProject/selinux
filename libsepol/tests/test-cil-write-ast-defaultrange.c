#include "test-cil-write-ast-defaultrange.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int cil_write_ast_defaultrange_test_init(void)
{
	return 0;
}

int cil_write_ast_defaultrange_test_cleanup(void)
{
	return 0;
}

/* A minimal MLS policy with one defaultrange statement per accepted value. */
static const char defaultrange_policy[] =
	"(class c1 (p))\n"
	"(class c2 (p))\n"
	"(class c3 (p))\n"
	"(class c4 (p))\n"
	"(class c5 (p))\n"
	"(class c6 (p))\n"
	"(class c7 (p))\n"
	"(classorder (c1 c2 c3 c4 c5 c6 c7))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(user u)\n"
	"(role r)\n"
	"(type t)\n"
	"(category c0)\n"
	"(categoryorder (c0))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(sensitivitycategory s0 (c0))\n"
	"(mls true)\n"
	"(allow t self (c1 (p)))\n"
	"(roletype r t)\n"
	"(userrole u r)\n"
	"(userlevel u (s0))\n"
	"(userrange u ((s0) (s0 (c0))))\n"
	"(sidcontext kernel (u r t ((s0) (s0))))\n"
	"(defaultrange c1 source low)\n"
	"(defaultrange c2 source high)\n"
	"(defaultrange c3 source low-high)\n"
	"(defaultrange c4 target low)\n"
	"(defaultrange c5 target high)\n"
	"(defaultrange c6 target low-high)\n"
	"(defaultrange c7 glblub)\n";

static const char *const defaultrange_written[] = {
	"(defaultrange (c1) source low)\n",
	"(defaultrange (c2) source high)\n",
	"(defaultrange (c3) source low-high)\n",
	"(defaultrange (c4) target low)\n",
	"(defaultrange (c5) target high)\n",
	"(defaultrange (c6) target low-high)\n",
	"(defaultrange (c7) glblub)\n",
	NULL,
};

/*
 * Every value cil_gen_defaultrange() accepts, including glblub, which has no
 * low/high part, must be written back as valid CIL, so that the written AST
 * can be compiled again.
 */
static void check_defaultrange(int (*write_ast)(FILE *out, cil_db_t *db))
{
	cil_db_t *db = NULL;
	char *buf = NULL;
	size_t len = 0;
	size_t i;
	FILE *out;
	int rc;

	cil_db_init(&db);
	rc = cil_add_file(db, "policy.cil", defaultrange_policy,
			  sizeof(defaultrange_policy) - 1);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(write_ast(out, db) == SEPOL_OK);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);
	cil_db_destroy(&db);

	CU_ASSERT_PTR_NULL(strstr(buf, "<?DEFAULT>"));
	for (i = 0; defaultrange_written[i]; i++)
		CU_ASSERT_PTR_NOT_NULL(strstr(buf, defaultrange_written[i]));

	cil_db_init(&db);
	rc = cil_add_file(db, "written.cil", buf, len);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	CU_ASSERT(cil_compile(db) == SEPOL_OK);
	cil_db_destroy(&db);

	free(buf);
}

static void test_cil_write_ast_defaultrange(void)
{
	check_defaultrange(cil_write_build_ast);
	check_defaultrange(cil_write_resolve_ast);
	check_defaultrange(cil_write_post_ast);
}

int cil_write_ast_defaultrange_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_write_ast_defaultrange",
				test_cil_write_ast_defaultrange)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
