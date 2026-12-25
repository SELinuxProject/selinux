#include "test-cil-write-ast.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

/* A minimal policy with strings that are only valid when quoted */
static const char quoting_policy[] =
	"(class file (read))\n"
	"(classorder (file))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(user system_u)\n"
	"(role object_r)\n"
	"(type www_t)\n"
	"(type tmp_t)\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(category c0)\n"
	"(categoryorder (c0))\n"
	"(allow www_t self (file (read)))\n"
	"(roletype object_r www_t)\n"
	"(roletype object_r tmp_t)\n"
	"(userrole system_u object_r)\n"
	"(userlevel system_u (s0))\n"
	"(userrange system_u ((s0) (s0)))\n"
	"(context www_con (system_u object_r www_t ((s0) (s0))))\n"
	"(sidcontext kernel www_con)\n"
	"(typetransition www_t tmp_t file \"a;b\" www_t)\n"
	"(filecon \"/srv/www(/.*)?\" any www_con)\n"
	"(filecon \"/srv/my files\" file www_con)\n"
	"(filecon \"/usr/lib/.*\\.so\" file www_con)\n"
	"(filecon \"\" any www_con)\n";

int cil_write_ast_test_init(void)
{
	return 0;
}

int cil_write_ast_test_cleanup(void)
{
	return 0;
}

/* Compile a CIL policy to its file contexts and its binary policy */
static int compile_cil(const char *name, const char *data, size_t size,
		       char **fc, size_t *fc_len, void **image,
		       size_t *image_len)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, name, data, size);
	if (rc == 0)
		rc = cil_compile(db);
	if (rc == 0)
		rc = cil_build_policydb(db, &pdb);
	if (rc == 0)
		rc = cil_filecons_to_string(db, fc, fc_len);
	if (rc == 0)
		rc = sepol_policydb_to_image(NULL, pdb, image, image_len);

	sepol_policydb_free(pdb);
	cil_db_destroy(&db);

	return rc;
}

/*
 * The parser stores a quoted string without its quotes, so the writer of the
 * parse tree must quote every string that is not a valid symbol. Otherwise
 * its output does not compile or, with a ';', compiles to another policy.
 */
static void test_cil_write_parse_ast_quoting(void)
{
	struct cil_db *db = NULL;
	char *parse = NULL, *fc1 = NULL, *fc2 = NULL;
	void *image1 = NULL, *image2 = NULL;
	size_t parse_len = 0, fc1_len = 0, fc2_len = 0;
	size_t image1_len = 0, image2_len = 0;
	FILE *out;

	cil_db_init(&db);
	CU_ASSERT_FATAL(cil_add_file(db, "quoting.cil", quoting_policy,
				     strlen(quoting_policy)) == 0);

	out = open_memstream(&parse, &parse_len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(cil_write_parse_ast(out, db) == 0);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(parse);
	cil_db_destroy(&db);

	/* one token per line: strings are quoted, symbols are not */
	CU_ASSERT_PTR_NOT_NULL(strstr(parse, " \"/srv/www(/.*)?\"\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(parse, " \"/srv/my files\"\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(parse, " \"/usr/lib/.*\\.so\"\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(parse, " \"a;b\"\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(parse, " \"\"\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(parse, " filecon\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(parse, " www_t\n"));

	/* the parse tree compiles to the same policy as its source */
	CU_ASSERT(compile_cil("quoting.cil", quoting_policy,
			      strlen(quoting_policy), &fc1, &fc1_len, &image1,
			      &image1_len) == 0);
	CU_ASSERT(compile_cil("parse.cil", parse, parse_len, &fc2, &fc2_len,
			      &image2, &image2_len) == 0);
	if (fc1 != NULL && fc2 != NULL && image1 != NULL && image2 != NULL) {
		CU_ASSERT(fc1_len == fc2_len && memcmp(fc1, fc2, fc1_len) == 0);
		CU_ASSERT(image1_len == image2_len &&
			  memcmp(image1, image2, image1_len) == 0);
	}

	free(image2);
	free(image1);
	free(fc2);
	free(fc1);
	free(parse);
}

int cil_write_ast_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_write_parse_ast_quoting",
				test_cil_write_parse_ast_quoting)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
