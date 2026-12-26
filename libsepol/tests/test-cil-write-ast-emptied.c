#include "test-cil-write-ast-emptied.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

#include <stdio.h>
#include <stdlib.h>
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
			   "(type t)\n"
			   "(roletype r t)\n"
			   "(sidcontext kernel (u r t ((s0) (s0))))\n"
			   "(allow t self (file (read)))\n"
			   "(tunable on true)\n"
			   "(tunable off false)\n"
			   "(boolean b true)\n";

static const char tunif[] = "(tunableif on\n"
			    "  (true (allow t self (file (write))))\n"
			    "  (false (dontaudit t self (file (write)))))\n"
			    "(tunableif off\n"
			    "  (true (auditallow t self (file (write)))))\n";

static const char tunif_nested[] =
	"(tunableif on\n"
	"  (true\n"
	"    (optional o\n"
	"      (tunableif off\n"
	"        (false (allow t self (file (write))))))))\n";

/* The true block ends up with no rules, so only the false block remains. */
static const char boolif_branch[] =
	"(booleanif b\n"
	"  (true\n"
	"    (tunableif off (true (allow t self (file (write))))))\n"
	"  (false\n"
	"    (tunableif on (true (dontaudit t self (file (write)))))))\n";

/* The whole booleanif ends up with no rules. */
static const char boolif_empty[] =
	"(booleanif b\n"
	"  (true\n"
	"    (tunableif off (true (allow t self (file (write)))))))\n";

/* A true or false block may hold nothing but a line mark. */
static const char boolif_linemark[] =
	"(booleanif b\n"
	"  (true\n"
	";;* lmx 1 b.te\n"
	"    (tunableif off (true (allow t self (file (write)))))\n"
	";;* lme\n"
	"))\n";

static const char in[] =
	"(optional o)\n"
	"(in o\n"
	"  (tunableif on (true (allow t self (file (write))))))\n";

int cil_write_ast_emptied_test_init(void)
{
	return 0;
}

int cil_write_ast_emptied_test_cleanup(void)
{
	return 0;
}

static cil_db_t *new_db(const char *cil1, const char *cil2)
{
	cil_db_t *db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "first.cil", cil1, strlen(cil1));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "second.cil", cil2, strlen(cil2));
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	return db;
}

static void compile(const char *cil1, const char *cil2, void **image,
		    size_t *len)
{
	cil_db_t *db = new_db(cil1, cil2);
	sepol_policydb_t *sepol_db = NULL;
	int rc;

	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_build_policydb(db, &sepol_db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = sepol_policydb_to_image(NULL, sepol_db, image, len);
	CU_ASSERT_FATAL(rc == 0);

	sepol_policydb_free(sepol_db);
	cil_db_destroy(&db);
}

/* Compiling the written AST must give the policy of the expected rules. */
static void test_phase(int (*write_ast)(FILE *out, cil_db_t *db),
		       const char *cil, const char *expected)
{
	cil_db_t *db = new_db(base, cil);
	void *image = NULL, *expected_image = NULL;
	size_t ast_len, len, expected_len;
	char *ast = NULL;
	FILE *out;
	int rc;

	out = open_memstream(&ast, &ast_len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	rc = write_ast(out, db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = fclose(out);
	CU_ASSERT_FATAL(rc == 0);
	cil_db_destroy(&db);

	compile(ast, "", &image, &len);
	compile(base, expected, &expected_image, &expected_len);

	CU_ASSERT_FATAL(len == expected_len);
	CU_ASSERT(memcmp(image, expected_image, len) == 0);

	free(expected_image);
	free(image);
	free(ast);
}

static void test_phases(const char *cil, const char *resolved)
{
	test_phase(cil_write_build_ast, cil, cil);
	test_phase(cil_write_resolve_ast, cil, resolved);
	test_phase(cil_write_post_ast, cil, resolved);
}

static void test_cil_write_ast_tunif(void)
{
	test_phases(tunif, tunif);
}

static void test_cil_write_ast_tunif_nested(void)
{
	test_phases(tunif_nested, tunif_nested);
}

static void test_cil_write_ast_boolif_branch(void)
{
	test_phases(boolif_branch, boolif_branch);
}

static void test_cil_write_ast_boolif_empty(void)
{
	test_phases(boolif_empty, "");
}

static void test_cil_write_ast_boolif_linemark(void)
{
	test_phases(boolif_linemark, boolif_linemark);
}

static void test_cil_write_ast_in(void)
{
	test_phases(in, in);
}

int cil_write_ast_emptied_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_write_ast_tunif",
				test_cil_write_ast_tunif)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_write_ast_tunif_nested",
				test_cil_write_ast_tunif_nested)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_write_ast_boolif_branch",
				test_cil_write_ast_boolif_branch)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_write_ast_boolif_empty",
				test_cil_write_ast_boolif_empty)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_write_ast_boolif_linemark",
				test_cil_write_ast_boolif_linemark)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL ==
	    CU_add_test(suite, "cil_write_ast_in", test_cil_write_ast_in)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
