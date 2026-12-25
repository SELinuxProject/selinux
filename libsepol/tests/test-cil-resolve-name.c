#include "test-cil-resolve-name.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include <stdio.h>
#include <string.h>

extern int mls;

static const char base[] =
	"(class file (read write))\n"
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
	"(allow kernel_t self (file (read)))\n"
	"(block tmpl\n"
	"  (blockabstract tmpl)\n"
	"  (type t)\n"
	"  (block sub)\n"
	"  (macro m ((type x)) (allow x self (file (write)))))\n"
	"(macro mac ((type x)) (type t))\n"
	"(optional opt (type opt_t))\n";

static char log_buf[4096];

static void capture_log_handler(__attribute__((unused)) int lvl,
				const char *msg)
{
	size_t len = strlen(log_buf);

	snprintf(log_buf + len, sizeof(log_buf) - len, "%s", msg);
}

static void stderr_log_handler(__attribute__((unused)) int lvl, const char *msg)
{
	fprintf(stderr, "%s", msg);
}

int cil_resolve_name_test_init(void)
{
	cil_set_log_level(CIL_ERR);
	cil_set_log_handler(capture_log_handler);
	return 0;
}

int cil_resolve_name_test_cleanup(void)
{
	cil_set_log_handler(stderr_log_handler);
	return 0;
}

/* Compile base plus module, keeping what the default log level lets through. */
static int compile(const char *module)
{
	cil_db_t *db = NULL;
	int rc;

	log_buf[0] = '\0';

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "module.cil", module, strlen(module));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);

	cil_db_destroy(&db);

	return rc;
}

/* The module is refused and msg is logged for its second line. */
static void test_failure(const char *module, const char *msg)
{
	CU_ASSERT(compile(module) != SEPOL_OK);
	CU_ASSERT_PTR_NOT_NULL(strstr(log_buf, msg));
	CU_ASSERT_PTR_NOT_NULL(strstr(log_buf, " at module.cil:2"));
}

/* The module compiles and nothing at all is logged. */
static void test_success(const char *module)
{
	CU_ASSERT(compile(module) == SEPOL_OK);
	CU_ASSERT_STRING_EQUAL(log_buf, "");
}

static void test_cil_resolve_name_abstract(void)
{
	static const char msg[] = "Found tmpl which is an abstract block";

	test_failure("\n(call tmpl.m (kernel_t))\n", msg);
	test_failure("\n(call .tmpl.m (kernel_t))\n", msg);
	test_failure("\n(allow tmpl.t self (file (read)))\n", msg);
	test_failure("(optional o\n(call tmpl.m (kernel_t)))\n", msg);
}

static void test_cil_resolve_name_not_block(void)
{
	test_failure("\n(allow mac.t self (file (read)))\n",
		     "Can only use macro name");
	test_failure("\n(allow opt.opt_t self (file (read)))\n",
		     "Can only use optional name");
}

static void test_cil_resolve_name_in(void)
{
	test_failure("\n(in after tmpl.sub (type u_t))\n",
		     "Failed to resolve in-statement");

	/*
	 * Until b.tmpl exists, tmpl.sub runs into the abstract block; the
	 * in-statement is then tried again. A valid policy has to stay quiet.
	 */
	test_success("(in after b (block tmpl (block sub)))\n"
		     "(block b (in after tmpl.sub (type u_t)))\n");
	test_success("(block b (in after tmpl.sub (type u_t)))\n"
		     "(in after b (block tmpl (block sub)))\n");
}

int cil_resolve_name_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_resolve_name_abstract",
				test_cil_resolve_name_abstract)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_resolve_name_not_block",
				test_cil_resolve_name_not_block)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_resolve_name_in",
				test_cil_resolve_name_in)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
