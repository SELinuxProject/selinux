#include "test-cil-policy.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

static const char booleanif_cil[] =
	"(class file (read))\n"
	"(classorder (file))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(user u)\n"
	"(role r)\n"
	"(type t)\n"
	"(roletype r t)\n"
	"(userrole u r)\n"
	"(userlevel u (s0))\n"
	"(userrange u ((s0) (s0)))\n"
	"(sidcontext kernel (u r t ((s0) (s0))))\n"
	"(boolean b1 true)\n"
	"(boolean b2 false)\n"
	"(boolean b3 false)\n"
	"(booleanif b1\n"
	"    (true (allow t self (file (read)))))\n"
	"(booleanif (not b1)\n"
	"    (true (allow t self (file (read)))))\n"
	"(booleanif (and b1 b2)\n"
	"    (true (allow t self (file (read)))))\n"
	"(booleanif (or b1 b2)\n"
	"    (true (allow t self (file (read)))))\n"
	"(booleanif (xor b1 b2)\n"
	"    (true (allow t self (file (read)))))\n"
	"(booleanif (eq b1 b2)\n"
	"    (true (allow t self (file (read)))))\n"
	"(booleanif (neq b1 b2)\n"
	"    (true (allow t self (file (read)))))\n"
	"(booleanif (and (or b1 b2) (not b3))\n"
	"    (true (allow t self (file (read)))))\n"
	"(booleanif (xor b1 (eq b2 b3))\n"
	"    (true (allow t self (file (read)))))\n";

int cil_policy_test_init(void)
{
	return 0;
}

int cil_policy_test_cleanup(void)
{
	return 0;
}

/*
 * An operand of a conditional expression is either a boolean or a nested
 * expression; the policy.conf writer must name the boolean in the former
 * case instead of treating every operand as a nested expression.
 */
static void test_cil_policy_booleanif_operands(void)
{
	struct cil_db *db = NULL;
	char *buf = NULL;
	size_t len = 0;
	FILE *out;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	if (cil_add_file(db, "booleanif.cil", booleanif_cil,
			 strlen(booleanif_cil)) != SEPOL_OK)
		CU_FAIL_FATAL("Failed to parse policy");

	if (cil_compile(db) != SEPOL_OK)
		CU_FAIL_FATAL("Failed to compile policy");

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	cil_write_policy_conf(out, db);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	CU_ASSERT_PTR_NULL(strstr(buf, "???"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "\nif (b1) {\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "\nif (! b1) {\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "\nif (b1 && b2) {\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "\nif (b1 || b2) {\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "\nif (b1 ^ b2) {\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "\nif (b1 == b2) {\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "\nif (b1 != b2) {\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "\nif ((b1 || b2) && (! b3)) {\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "\nif (b1 ^ (b2 == b3)) {\n"));

	free(buf);
	cil_db_destroy(&db);
}

int cil_policy_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_policy_booleanif_operands",
				test_cil_policy_booleanif_operands)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
