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

static const char genfscon_cil[] =
	"(class file (read))\n"
	"(class dir (read))\n"
	"(class chr_file (read))\n"
	"(class blk_file (read))\n"
	"(class sock_file (read))\n"
	"(class fifo_file (read))\n"
	"(class lnk_file (read))\n"
	"(classorder (file dir chr_file blk_file sock_file fifo_file lnk_file))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(user system_u)\n"
	"(role object_r)\n"
	"(type proc_t)\n"
	"(category c0)\n"
	"(categoryorder (c0))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(sensitivitycategory s0 (c0))\n"
	"(allow proc_t self (file (read)))\n"
	"(roletype object_r proc_t)\n"
	"(userrole system_u object_r)\n"
	"(userlevel system_u (s0))\n"
	"(userrange system_u ((s0) (s0)))\n"
	"(context proc_ctx (system_u object_r proc_t ((s0) (s0))))\n"
	"(sidcontext kernel proc_ctx)\n"
	"(genfscon proc \"/none\" proc_ctx)\n"
	"(genfscon proc \"/any\" any proc_ctx)\n"
	"(genfscon proc \"/file\" file proc_ctx)\n"
	"(genfscon proc \"/dir\" dir proc_ctx)\n"
	"(genfscon proc \"/char\" char proc_ctx)\n"
	"(genfscon proc \"/block\" block proc_ctx)\n"
	"(genfscon proc \"/socket\" socket proc_ctx)\n"
	"(genfscon proc \"/pipe\" pipe proc_ctx)\n"
	"(genfscon proc \"/symlink\" symlink proc_ctx)\n";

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

/*
 * A genfscon rule can be for one type of file: policy.conf has a flag for
 * it between the path and the context. A rule without a type has none.
 */
static void test_cil_policy_genfscon_file_type(void)
{
	static const char *const expected[] = {
		"\ngenfscon proc /none system_u:object_r:proc_t",
		"\ngenfscon proc /any system_u:object_r:proc_t",
		"\ngenfscon proc /file -- system_u:object_r:proc_t",
		"\ngenfscon proc /dir -d system_u:object_r:proc_t",
		"\ngenfscon proc /char -c system_u:object_r:proc_t",
		"\ngenfscon proc /block -b system_u:object_r:proc_t",
		"\ngenfscon proc /socket -s system_u:object_r:proc_t",
		"\ngenfscon proc /pipe -p system_u:object_r:proc_t",
		"\ngenfscon proc /symlink -l system_u:object_r:proc_t",
	};
	struct cil_db *db = NULL;
	char *buf = NULL;
	size_t len = 0;
	size_t i;
	FILE *out;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	if (cil_add_file(db, "genfscon.cil", genfscon_cil,
			 strlen(genfscon_cil)) != SEPOL_OK)
		CU_FAIL_FATAL("Failed to parse policy");

	if (cil_compile(db) != SEPOL_OK)
		CU_FAIL_FATAL("Failed to compile policy");

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	cil_write_policy_conf(out, db);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	for (i = 0; i < sizeof(expected) / sizeof(expected[0]); i++)
		CU_ASSERT_PTR_NOT_NULL(strstr(buf, expected[i]));

	free(buf);
	cil_db_destroy(&db);
}

int cil_policy_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_policy_genfscon_file_type",
				test_cil_policy_genfscon_file_type)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_booleanif_operands",
				test_cil_policy_booleanif_operands)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
