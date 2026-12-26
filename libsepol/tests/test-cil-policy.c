#include "test-cil-policy.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

int cil_policy_test_init(void)
{
	return 0;
}

int cil_policy_test_cleanup(void)
{
	return 0;
}

static const char booleanif_order_cil[] =
	"(class file (read write))\n"
	"(classorder (file))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(user u)\n"
	"(role r)\n"
	"(type t)\n"
	"(type true_t)\n"
	"(type false_t)\n"
	"(roletype r t)\n"
	"(userrole u r)\n"
	"(userlevel u (s0))\n"
	"(userrange u ((s0) (s0)))\n"
	"(sidcontext kernel (u r t ((s0) (s0))))\n"
	"(boolean b1 true)\n"
	"(boolean b2 true)\n"
	"(boolean b3 true)\n"
	"(boolean b4 true)\n"
	"(booleanif b1\n"
	"    (true (allow t true_t (file (read))))\n"
	"    (false (allow t false_t (file (read)))))\n"
	"(booleanif b2\n"
	"    (false (allow t false_t (file (write))))\n"
	"    (true (allow t true_t (file (write)))))\n"
	"(booleanif b3\n"
	"    (false (allow t false_t (file (read write)))))\n"
	"(booleanif b4\n"
	"    (true (allow t true_t (file (read write)))))\n";

/*
 * The true and the false block of a booleanif can be written in either
 * order: each goes to its side of the if statement.
 */
static void test_cil_policy_booleanif_block_order(void)
{
	static const char *const expected[] = {
		"\nif (b1) {\n"
		"allow t true_t : file { read };\n"
		"} else {\n"
		"allow t false_t : file { read };\n"
		"}\n",
		"\nif (b2) {\n"
		"allow t true_t : file { write };\n"
		"} else {\n"
		"allow t false_t : file { write };\n"
		"}\n",
		"\nif (b3) {\n"
		"} else {\n"
		"allow t false_t : file { read write };\n"
		"}\n",
		"\nif (b4) {\n"
		"allow t true_t : file { read write };\n"
		"}\n",
	};
	struct cil_db *db = NULL;
	char *buf = NULL;
	size_t len = 0;
	size_t i;
	FILE *out;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	if (cil_add_file(db, "booleanif_order.cil", booleanif_order_cil,
			 strlen(booleanif_order_cil)) != SEPOL_OK)
		CU_FAIL_FATAL("Failed to parse policy");

	if (cil_compile(db) != SEPOL_OK)
		CU_FAIL_FATAL("Failed to compile policy");

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	cil_write_policy_conf(out, db);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	for (i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
		if (strstr(buf, expected[i]) == NULL) {
			CU_FAIL("statement missing from policy.conf");
			fprintf(stderr, "\n<expected: '''%s'''>\n",
				expected[i]);
		}
	}

	free(buf);
	cil_db_destroy(&db);
}

int cil_policy_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_policy_booleanif_block_order",
				test_cil_policy_booleanif_block_order)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
