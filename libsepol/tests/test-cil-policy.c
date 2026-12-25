#include "test-cil-policy.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>
#include <sepol/kernel_to_conf.h>
#include <sepol/policydb.h>
#include <sepol/policydb/policydb.h>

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

/*
 * The attributes below are all ones the binary policy writer expands instead
 * of keeping: used only as the source of a "self" rule, marked with
 * expandtypeattribute, generated and used only in a neverallow rule, and not
 * used at all.
 */
static const char attr_policy[] =
	"(class file (read write))\n"
	"(classorder (file))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(user sys_u)\n"
	"(role sys_r)\n"
	"(type kern_t)\n"
	"(roletype sys_r kern_t)\n"
	"(userrole sys_u sys_r)\n"
	"(userlevel sys_u (s0))\n"
	"(userrange sys_u ((s0) (s0)))\n"
	"(sidcontext kernel (sys_u sys_r kern_t ((s0) (s0))))\n"
	"(type app_t)\n"
	"(type daemon_t)\n"
	"(type secret_t)\n"
	"(typeattribute self_attr)\n"
	"(typeattributeset self_attr (app_t daemon_t))\n"
	"(allow self_attr self (file (read)))\n"
	"(typeattribute expand_attr)\n"
	"(typeattributeset expand_attr (app_t))\n"
	"(expandtypeattribute (expand_attr) true)\n"
	"(neverallow expand_attr secret_t (file (write)))\n"
	"(typeattribute test_typeattr_1)\n"
	"(typeattributeset test_typeattr_1 (not (secret_t kern_t)))\n"
	"(neverallow test_typeattr_1 secret_t (file (read)))\n"
	"(typeattribute unused_attr)\n"
	"(typeattributeset unused_attr (secret_t))\n";

/*
 * policy.conf declares every type attribute and names it in the rules, so
 * the members of every attribute must be written as well; otherwise the
 * rules on an attribute that the binary policy writer would have expanded
 * apply to no type at all.
 */
static void test_cil_policy_typeattributes(void)
{
	static const char *const expected[] = {
		"attribute self_attr;\n",
		"attribute expand_attr;\n",
		"attribute test_typeattr_1;\n",
		"attribute unused_attr;\n",
		"allow self_attr self : file { read };\n",
		"neverallow expand_attr secret_t : file { write };\n",
		"neverallow test_typeattr_1 secret_t : file { read };\n",
		"typeattribute app_t self_attr, expand_attr, test_typeattr_1;\n",
		"typeattribute daemon_t self_attr, test_typeattr_1;\n",
		"typeattribute secret_t unused_attr;\n",
	};
	struct cil_db *db = NULL;
	char *buf = NULL;
	size_t len = 0;
	unsigned int i;
	FILE *out;

	cil_db_init(&db);
	CU_ASSERT_PTR_NOT_NULL_FATAL(db);
	cil_set_mls(db, mls);
	/* as secil2conf does */
	cil_set_attrs_expand_generated(db, 0);
	cil_set_attrs_expand_size(db, 0);

	CU_ASSERT_FATAL(cil_add_file(db, "attr_policy.cil", attr_policy,
				     strlen(attr_policy)) == SEPOL_OK);
	CU_ASSERT_FATAL(cil_compile(db) == SEPOL_OK);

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
	/* kern_t is in no attribute */
	CU_ASSERT_PTR_NULL(strstr(buf, "typeattribute kern_t "));

	free(buf);
	cil_db_destroy(&db);
}

static const char roleattribute_cil[] =
	"(class file (write))\n"
	"(classorder (file))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(type user_t)\n"
	"(type sysadm_t)\n"
	"(type etc_t)\n"
	"(role user_r)\n"
	"(roletype user_r user_t)\n"
	"(role sysadm_r)\n"
	"(roletype sysadm_r sysadm_t)\n"
	"(role object_r)\n"
	"(roletype object_r etc_t)\n"
	"(roleattribute ordinary_roles)\n"
	"(roleattributeset ordinary_roles (user_r object_r))\n"
	"(user u)\n"
	"(userrole u user_r)\n"
	"(userrole u sysadm_r)\n"
	"(userrole u object_r)\n"
	"(userlevel u (s0))\n"
	"(userrange u ((s0) (s0)))\n"
	"(sidcontext kernel (u sysadm_r sysadm_t ((s0) (s0))))\n"
	"(allow user_t etc_t (file (write)))\n"
	"(allow sysadm_t etc_t (file (write)))\n"
	"(constrain (file (write)) (or (eq r1 sysadm_r) (neq r2 ordinary_roles)))\n"
	"(mlsconstrain (file (write)) (eq l1 l2))\n";

/*
 * policy.conf has the role object_r without a declaration, but not what
 * role attributes it is in: a constraint that names such an attribute is
 * for object_r as well only when that is written.
 */
static void test_cil_policy_roleattribute_object_r(void)
{
	struct cil_db *db = NULL;
	char *buf = NULL;
	size_t len = 0;
	FILE *out;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	if (cil_add_file(db, "roleattribute.cil", roleattribute_cil,
			 strlen(roleattribute_cil)) != SEPOL_OK)
		CU_FAIL_FATAL("Failed to parse policy");

	if (cil_compile(db) != SEPOL_OK)
		CU_FAIL_FATAL("Failed to compile policy");

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	cil_write_policy_conf(out, db);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	CU_ASSERT_PTR_NOT_NULL(
		strstr(buf, "\nroleattribute user_r ordinary_roles;\n"));
	CU_ASSERT_PTR_NOT_NULL(
		strstr(buf, "\nroleattribute object_r ordinary_roles;\n"));
	/* object_r is not declared, has no types and is not a role of a user */
	CU_ASSERT_PTR_NULL(strstr(buf, "role object_r"));
	CU_ASSERT_PTR_NOT_NULL(
		strstr(buf, "\nuser u roles { user_r sysadm_r }"));

	free(buf);
	cil_db_destroy(&db);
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

static const char star_name_cil[] =
	"(class file (create read))\n"
	"(classorder (file))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(user u)\n"
	"(role r)\n"
	"(userrole u r)\n"
	"(userlevel u (s0))\n"
	"(userrange u ((s0) (s0)))\n"
	"(type daemon_t)\n"
	"(type daemon_tmp_t)\n"
	"(type cond_t)\n"
	"(type cond_tmp_t)\n"
	"(type app_t)\n"
	"(type app_tmp_t)\n"
	"(type tmp_t)\n"
	"(roletype r daemon_t)\n"
	"(sidcontext kernel (u r daemon_t ((s0) (s0))))\n"
	"(allow daemon_t tmp_t (file (create read)))\n"
	"(boolean cond_b true)\n"
	"(macro tmp_file ((type DOMAIN) (name NAME) (type FILE))\n"
	"    (typetransition DOMAIN tmp_t file NAME FILE))\n"
	"(call tmp_file (daemon_t \"*\" daemon_tmp_t))\n"
	"(booleanif cond_b\n"
	"    (true (call tmp_file (cond_t \"*\" cond_tmp_t))))\n"
	"(call tmp_file (app_t \"db\" app_tmp_t))\n";

/*
 * A macro that takes the name of a type transition as a parameter is
 * called with "*" for a transition without a name.
 */
static void test_cil_policy_typetransition_star_name(void)
{
	static const char *const expected[] = {
		"\ntype_transition daemon_t tmp_t : file daemon_tmp_t;\n",
		"\ntype_transition cond_t tmp_t : file cond_tmp_t;\n",
		"\ntype_transition app_t tmp_t : file app_tmp_t \"db\";\n",
	};
	struct cil_db *db = NULL;
	char *buf = NULL;
	size_t len = 0;
	size_t i;
	FILE *out;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	if (cil_add_file(db, "star_name.cil", star_name_cil,
			 strlen(star_name_cil)) != SEPOL_OK)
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
	CU_ASSERT_PTR_NULL(strstr(buf, "\"*\""));

	free(buf);
	cil_db_destroy(&db);
}

static const char user_without_role_cil[] =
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
	"(allow t self (file (read)))\n"
	"(user lonely_u)\n"
	"(userlevel lonely_u (s0))\n"
	"(userrange lonely_u ((s0) (s0)))\n";

/*
 * A user statement of policy.conf needs a role. A user without one is
 * written with object_r, which every user has.
 */
static void test_cil_policy_user_without_role(void)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	char *buf = NULL;
	size_t len = 0;
	FILE *out;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	if (cil_add_file(db, "user.cil", user_without_role_cil,
			 strlen(user_without_role_cil)) != SEPOL_OK)
		CU_FAIL_FATAL("Failed to parse policy");

	if (cil_compile(db) != SEPOL_OK)
		CU_FAIL_FATAL("Failed to compile policy");

	/* from CIL */
	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	cil_write_policy_conf(out, db);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "\nuser lonely_u roles object_r"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "\nuser u roles r"));
	free(buf);
	buf = NULL;

	/* from the binary policy */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		CU_FAIL_FATAL("Failed to build policy");

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT_EQUAL(sepol_kernel_policydb_to_conf(out, &pdb->p), 0);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "\nuser lonely_u roles object_r"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "\nuser u roles r"));
	free(buf);

	sepol_policydb_free(pdb);
	cil_db_destroy(&db);
}

int cil_policy_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_policy_user_without_role",
				test_cil_policy_user_without_role)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_typetransition_star_name",
				test_cil_policy_typetransition_star_name)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_booleanif_block_order",
				test_cil_policy_booleanif_block_order)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_roleattribute_object_r",
				test_cil_policy_roleattribute_object_r)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_typeattributes",
				test_cil_policy_typeattributes)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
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
