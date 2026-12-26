#include "test-cil-write-ast-blockinherit.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define POLICY_NAME "blockinherit.cil"

static const char policy[] =
	"(class CLASS (PERM))\n"
	"(classorder (CLASS))\n"
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(user USER)\n"
	"(role ROLE)\n"
	"(type TYPE)\n"
	"(category CAT)\n"
	"(categoryorder (CAT))\n"
	"(sensitivity SENS)\n"
	"(sensitivityorder (SENS))\n"
	"(sensitivitycategory SENS (CAT))\n"
	"(allow TYPE self (CLASS (PERM)))\n"
	"(roletype ROLE TYPE)\n"
	"(userrole USER ROLE)\n"
	"(userlevel USER (SENS))\n"
	"(userrange USER ((SENS)(SENS (CAT))))\n"
	"(sidcontext SID (USER ROLE TYPE ((SENS)(SENS))))\n"
	"(block template\n"
	"    (type data_t))\n"
	"(block empty)\n"
	"(block web\n"
	"    (blockinherit template))\n"
	"(block mail\n"
	"    (blockinherit empty))\n";

int cil_write_ast_blockinherit_test_init(void)
{
	return 0;
}

int cil_write_ast_blockinherit_test_cleanup(void)
{
	return 0;
}

static char *write_ast(int (*write_fn)(FILE *out, cil_db_t *db),
		       const char *name, const char *data, size_t size)
{
	cil_db_t *db = NULL;
	char *buf = NULL;
	size_t len = 0;
	FILE *out;

	cil_db_init(&db);
	CU_ASSERT_FATAL(cil_add_file(db, name, data, size) == SEPOL_OK);

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(write_fn(out, db) == SEPOL_OK);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	cil_db_destroy(&db);

	return buf;
}

static int paren_depth(const char *str)
{
	int depth = 0;

	for (; *str; str++) {
		if (*str == '(') {
			depth++;
		} else if (*str == ')') {
			if (depth == 0)
				return -1;
			depth--;
		}
	}

	return depth;
}

/*
 * The statements of an inherited block are copied below the blockinherit
 * node when it is resolved, so the writer must keep the blockinherit open
 * until they have been written, as it does for a call.
 */
static void check_blockinherit(int (*write_fn)(FILE *out, cil_db_t *db))
{
	char *ast, *parse;

	ast = write_ast(write_fn, POLICY_NAME, policy, strlen(policy));

	CU_ASSERT(paren_depth(ast) == 0);
	CU_ASSERT_PTR_NOT_NULL(strstr(ast, "(block web\n"
					   "    (blockinherit template\n"
					   "        (type web.data_t)\n"
					   "    )\n"
					   ")\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(ast, "(block mail\n"
					   "    (blockinherit empty)\n"
					   ")\n"));

	/* what has been written must be readable by the CIL parser */
	parse = write_ast(cil_write_parse_ast, POLICY_NAME, ast, strlen(ast));
	CU_ASSERT(paren_depth(parse) == 0);

	free(parse);
	free(ast);
}

static void test_cil_write_ast_blockinherit_build(void)
{
	char *ast;

	ast = write_ast(cil_write_build_ast, POLICY_NAME, policy,
			strlen(policy));

	CU_ASSERT(paren_depth(ast) == 0);
	CU_ASSERT_PTR_NOT_NULL(strstr(ast, "(block web\n"
					   "    (blockinherit template)\n"
					   ")\n"));

	free(ast);
}

static void test_cil_write_ast_blockinherit_resolve(void)
{
	check_blockinherit(cil_write_resolve_ast);
}

static void test_cil_write_ast_blockinherit_post(void)
{
	check_blockinherit(cil_write_post_ast);
}

int cil_write_ast_blockinherit_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_write_ast_blockinherit_build",
				test_cil_write_ast_blockinherit_build)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_write_ast_blockinherit_resolve",
				test_cil_write_ast_blockinherit_resolve)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_write_ast_blockinherit_post",
				test_cil_write_ast_blockinherit_post)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
