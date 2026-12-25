#include "test-cil-ast-size.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

#include <stdio.h>
#include <stdlib.h>

extern int mls;

static const char base_policy[] = "(class file (read write))\n"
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
				  "(type a)\n"
				  "(type b)\n"
				  "(typeattribute ab)\n"
				  "(typeattributeset ab (a b))\n"
				  "(roletype r a)\n"
				  "(sidcontext kernel (u r a ((s0) (s0))))\n"
				  "(allow a self (file (read)))\n";

/* Set while a test compiles a policy that is expected to be rejected. */
static int expect_error;

static void log_handler(int lvl __attribute__((unused)), const char *msg)
{
	if (!expect_error)
		fprintf(stderr, "%s", msg);
}

int cil_ast_size_test_init(void)
{
	cil_set_log_handler(log_handler);
	return 0;
}

int cil_ast_size_test_cleanup(void)
{
	return 0;
}

static void put_repeated(FILE *f, const char *text, unsigned int count)
{
	while (count--)
		fputs(text, f);
}

/* Write a macro whose body is one statement, repeated. */
static void put_macro(FILE *f, const char *name, const char *statement,
		      unsigned int count)
{
	fprintf(f, "(macro %s ()", name);
	put_repeated(f, statement, count);
	fputs(")\n", f);
}

/*
 * Start a policy with macros that expand to much more than their source. A
 * call of m4 adds 111111 nodes to the AST: itself, 11110 calls of m3 to m0
 * and 100000 statements that no deny rule touches. A call of n1 adds 10101
 * nodes, 10000 of which are allow rules.
 */
static FILE *start_policy(char **text, size_t *len)
{
	FILE *f = open_memstream(text, len);

	CU_ASSERT_PTR_NOT_NULL_FATAL(f);
	fputs(base_policy, f);
	put_macro(f, "m0", " (typepermissive a)", 10);
	put_macro(f, "m1", " (call m0)", 10);
	put_macro(f, "m2", " (call m1)", 10);
	put_macro(f, "m3", " (call m2)", 10);
	put_macro(f, "m4", " (call m3)", 10);
	put_macro(f, "n0", " (allow ab ab (file (read write)))", 100);
	put_macro(f, "n1", " (call n0)", 100);
	return f;
}

static cil_db_t *finish_policy(FILE *f, char **text, size_t *len)
{
	cil_db_t *db = NULL;

	CU_ASSERT_FATAL(fclose(f) == 0);
	cil_db_init(&db);
	cil_set_mls(db, mls);
	CU_ASSERT_FATAL(cil_add_file(db, "test.cil", *text, *len) == SEPOL_OK);
	free(*text);
	return db;
}

/*
 * The amount of source alone must never get a policy rejected. Here the
 * parse tree, the part of it that is walked to build the AST, and the AST
 * once the called statements are copied in all have more than 2^20 nodes.
 */
static void test_cil_ast_size_large(void)
{
	sepol_policydb_t *pdb = NULL;
	cil_db_t *db;
	char *text;
	size_t len;
	FILE *f;

	f = start_policy(&text, &len);
	fputs("(macro m () (typepermissive a) (typepermissive b))\n", f);
	put_repeated(f, "(call m)\n", 530000);
	db = finish_policy(f, &text, &len);

	f = fopen("/dev/null", "w");
	CU_ASSERT_PTR_NOT_NULL_FATAL(f);
	CU_ASSERT(cil_write_parse_ast(f, db) == SEPOL_OK);
	fclose(f);

	CU_ASSERT_FATAL(cil_compile(db) == SEPOL_OK);
	CU_ASSERT_FATAL(cil_build_policydb(db, &pdb) == SEPOL_OK);

	sepol_policydb_free(pdb);
	cil_db_destroy(&db);
}

/*
 * Compile a policy of a few lines that calls m4 and n1 as often as given
 * and optionally has a deny rule, which turns each of the allow rules from
 * n1 into three.
 */
static int compile_calls(unsigned int m4_calls, unsigned int n1_calls,
			 int with_deny)
{
	cil_db_t *db;
	char *text;
	size_t len;
	FILE *f;
	int rc;

	f = start_policy(&text, &len);
	put_repeated(f, "(call m4)", m4_calls);
	put_repeated(f, "(call n1)", n1_calls);
	if (with_deny)
		fputs("(deny a a (file (read)))", f);
	db = finish_policy(f, &text, &len);

	rc = cil_compile(db);

	cil_db_destroy(&db);
	return rc;
}

static void check_rejected(unsigned int m4_calls, unsigned int n1_calls,
			   int with_deny)
{
	int rc;

	expect_error = 1;
	rc = compile_calls(m4_calls, n1_calls, with_deny);
	expect_error = 0;

	CU_ASSERT_NOT_EQUAL(rc, SEPOL_OK);
}

/* A small source that expands to more than 2^20 nodes must be rejected. */
static void test_cil_ast_size_calls(void)
{
	/* 111111 and 1111110 nodes from the calls */
	CU_ASSERT_EQUAL(compile_calls(1, 0, 0), SEPOL_OK);
	check_rejected(10, 0, 0);
}

/*
 * So must one that stays below 2^20 nodes when it is resolved and only gets
 * larger when the deny rule is processed.
 */
static void test_cil_ast_size_deny(void)
{
	CU_ASSERT_EQUAL(compile_calls(1, 1, 1), SEPOL_OK);
	/* 959595 nodes from the calls, 1099595 after the deny rule */
	CU_ASSERT_EQUAL(compile_calls(8, 7, 0), SEPOL_OK);
	check_rejected(8, 7, 1);
}

int cil_ast_size_add_tests(CU_pSuite suite)
{
	if (NULL ==
	    CU_add_test(suite, "cil_ast_size_large", test_cil_ast_size_large)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL ==
	    CU_add_test(suite, "cil_ast_size_calls", test_cil_ast_size_calls)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL ==
	    CU_add_test(suite, "cil_ast_size_deny", test_cil_ast_size_deny)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
