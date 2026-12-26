#include "test-cil-emptyname.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

#include <stdlib.h>
#include <string.h>

extern int mls;

static const char base[] = "(class file (read))\n"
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
			   "(context ctx (u r t ((s0) (s0))))\n"
			   "(sidcontext kernel ctx)\n"
			   "(allow t self (file (read)))\n"
			   "(macro m ((name n))\n"
			   "  (typetransition t t file n t))\n";

int cil_emptyname_test_init(void)
{
	return 0;
}

int cil_emptyname_test_cleanup(void)
{
	return 0;
}

/*
 * Tell whether the compiler takes the statement on top of the base policy.
 * What it takes must also be readable: writing the image reads it back.
 */
static int accepted(int target, const char *cil)
{
	cil_db_t *db = NULL;
	sepol_policydb_t *sepol_db = NULL;
	void *data = NULL;
	size_t len;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, target);
	if (target == SEPOL_TARGET_XEN)
		cil_set_policy_version(db, POLICYDB_XEN_VERSION_MAX);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "test.cil", cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	rc = cil_compile(db);
	if (rc == SEPOL_OK)
		rc = cil_build_policydb(db, &sepol_db);
	if (rc == SEPOL_OK) {
		CU_ASSERT_EQUAL(sepol_policydb_to_image(NULL, sepol_db, &data,
							&len),
				0);
		free(data);
		sepol_policydb_free(sepol_db);
	}

	cil_db_destroy(&db);

	return rc == SEPOL_OK;
}

static void test_cil_emptyname_typetransition(void)
{
	const int target = SEPOL_TARGET_SELINUX;

	CU_ASSERT(accepted(target, "(typetransition t t file \"a\" t)"));
	CU_ASSERT(accepted(target, "(typetransition t t file \"*\" t)"));
	CU_ASSERT(!accepted(target, "(typetransition t t file \"\" t)"));

	CU_ASSERT(accepted(target, "(call m (\"a\"))"));
	CU_ASSERT(accepted(target, "(call m (\"*\"))"));
	CU_ASSERT(!accepted(target, "(call m (\"\"))"));
}

static void test_cil_emptyname_ocontext(void)
{
	const int target = SEPOL_TARGET_SELINUX;

	CU_ASSERT(accepted(target, "(netifcon \"eth0\" ctx ctx)"));
	CU_ASSERT(!accepted(target, "(netifcon \"\" ctx ctx)"));

	CU_ASSERT(accepted(target, "(fsuse xattr \"ext4\" ctx)"));
	CU_ASSERT(!accepted(target, "(fsuse xattr \"\" ctx)"));

	CU_ASSERT(accepted(target, "(ibendportcon \"mlx5_0\" 1 ctx)"));
	CU_ASSERT(!accepted(target, "(ibendportcon \"\" 1 ctx)"));
}

static void test_cil_emptyname_genfscon(void)
{
	const int target = SEPOL_TARGET_SELINUX;

	CU_ASSERT(accepted(target, "(genfscon \"proc\" \"/\" ctx)"));
	CU_ASSERT(!accepted(target, "(genfscon \"\" \"/\" ctx)"));
	CU_ASSERT(!accepted(target, "(genfscon \"proc\" \"\" ctx)"));

	/* Under the wildcard capability an empty path is written as "*". */
	CU_ASSERT(accepted(target, "(policycap genfs_seclabel_wildcard)\n"
				   "(genfscon \"proc\" \"\" ctx)"));
}

static void test_cil_emptyname_devicetreecon(void)
{
	const int target = SEPOL_TARGET_XEN;

	CU_ASSERT(accepted(target, "(devicetreecon \"/soc\" ctx)"));
	CU_ASSERT(!accepted(target, "(devicetreecon \"\" ctx)"));
}

int cil_emptyname_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_emptyname_typetransition",
				test_cil_emptyname_typetransition)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_emptyname_ocontext",
				test_cil_emptyname_ocontext)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_emptyname_genfscon",
				test_cil_emptyname_genfscon)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_emptyname_devicetreecon",
				test_cil_emptyname_devicetreecon)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
