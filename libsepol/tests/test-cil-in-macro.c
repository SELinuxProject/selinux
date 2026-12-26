#include "test-cil-in-macro.h"

#include "helpers.h"

#include <sepol/cil/cil.h>

#include <stdio.h>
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
			   "(macro helper ()\n"
			   "  (allow kernel_t self (file (write))))\n";

/* An after in-statement may still add what a macro is allowed to contain. */
static const char after_allowed[] = "(macro setup ())\n"
				    "(in after setup\n"
				    "  (type t)\n"
				    "  (call helper))\n"
				    "(block b\n"
				    "  (call setup))\n";

static const char before_macro[] = "(macro setup ())\n"
				   "(in before setup\n"
				   "  (macro helper ()))\n"
				   "(block b\n"
				   "  (call setup)\n"
				   "  (call helper))\n";

static const char after_macro[] = "(macro setup ())\n"
				  "(in after setup\n"
				  "  (macro helper ()))\n"
				  "(block b\n"
				  "  (call setup)\n"
				  "  (call helper))\n";

static const char after_block[] = "(macro setup ())\n"
				  "(in after setup\n"
				  "  (block sub))\n"
				  "(block b\n"
				  "  (call setup))\n";

/* The calls come first, so they are expanded before the macro is reached. */
static const char after_call_first[] = "(block b\n"
				       "  (call setup)\n"
				       "  (call helper))\n"
				       "(macro setup ())\n"
				       "(in after setup\n"
				       "  (macro helper ()))\n";

/* The target macro is only there after the blockinherit has been resolved. */
static const char after_inherited[] = "(block t\n"
				      "  (blockabstract t)\n"
				      "  (macro setup ()))\n"
				      "(block b\n"
				      "  (blockinherit t)\n"
				      "  (call setup)\n"
				      "  (call helper))\n"
				      "(in after b.setup\n"
				      "  (macro helper ()))\n";

/* The target is an optional in a macro that nothing calls. */
static const char after_optional[] = "(macro setup ()\n"
				     "  (optional o\n"
				     "    (call helper)))\n"
				     "(in after setup.o\n"
				     "  (macro helper ()))\n";

static const char *expected_msg;
static int expected_msg_found;

static void log_handler(__attribute__((unused)) int lvl, const char *msg)
{
	if (!expected_msg)
		fprintf(stderr, "%s", msg);
	else if (strstr(msg, expected_msg))
		expected_msg_found = 1;
}

int cil_in_macro_test_init(void)
{
	cil_set_log_handler(log_handler);
	return 0;
}

int cil_in_macro_test_cleanup(void)
{
	return 0;
}

/* With msg, compiling cil has to fail and log msg; without, it has to work. */
static void test_compile(const char *cil, const char *msg)
{
	cil_db_t *db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "in.cil", cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	expected_msg = msg;
	expected_msg_found = 0;
	rc = cil_compile(db);
	expected_msg = NULL;

	if (msg) {
		CU_ASSERT(rc != SEPOL_OK);
		CU_ASSERT(expected_msg_found);
	} else {
		CU_ASSERT(rc == SEPOL_OK);
	}

	cil_db_destroy(&db);
}

static void test_cil_in_macro_allowed(void)
{
	test_compile(after_allowed, NULL);
}

static void test_cil_in_macro_before(void)
{
	test_compile(before_macro, "macro is not allowed in macro");
}

static void test_cil_in_macro_after(void)
{
	test_compile(after_macro, "macro is not allowed in macro");
	test_compile(after_block, "block is not allowed in macro");
	test_compile(after_call_first, "macro is not allowed in macro");
	test_compile(after_inherited, "macro is not allowed in macro");
	test_compile(after_optional, "macro is not allowed in macro");
}

int cil_in_macro_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_in_macro_allowed",
				test_cil_in_macro_allowed)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_in_macro_before",
				test_cil_in_macro_before)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL ==
	    CU_add_test(suite, "cil_in_macro_after", test_cil_in_macro_after)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
