#include "test-cil-empty-cats.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * "none" is a category set whose expression matches no category. Wherever a
 * level refers to it, the text form has to be the sensitivity alone: the ':'
 * belongs to the categories and must not be written without any.
 */
static const char policy[] =
	"(class file (read))\n"
	"(classorder (file))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(category c0)\n"
	"(category c1)\n"
	"(categoryorder (c0 c1))\n"
	"(categoryset none (and (c0) (c1)))\n"
	"(sensitivity s0)\n"
	"(sensitivity s1)\n"
	"(sensitivityorder (s0 s1))\n"
	"(sensitivitycategory s0 none)\n"
	"(sensitivitycategory s1 (range c0 c1))\n"
	"(user u)\n"
	"(role r)\n"
	"(type t)\n"
	"(userrole u r)\n"
	"(roletype r t)\n"
	"(userlevel u (s0 none))\n"
	"(userrange u ((s0 none) (s1 (range c0 c1))))\n"
	"(sidcontext kernel (u r t ((s0) (s0))))\n"
	"(allow t self (file (read)))\n"
	"(filecon \"/a\" any (u r t ((s0 none) (s0 none))))\n"
	"(filecon \"/b\" any (u r t ((s0 none) (s1 (c0)))))\n"
	"(filecon \"/c\" any (u r t ((s0) (s1 (not (all))))))\n"
	"(portcon tcp 80 (u r t ((s0 none) (s1 none))))\n"
	"(selinuxuser alice u ((s0 none) (s1 (c0))))\n";

int cil_empty_cats_test_init(void)
{
	return 0;
}

int cil_empty_cats_test_cleanup(void)
{
	return 0;
}

static cil_db_t *compile_policy(void)
{
	cil_db_t *db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, 1);

	rc = cil_add_file(db, "policy.cil", policy, strlen(policy));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	return db;
}

static void test_cil_empty_cats_filecons(void)
{
	cil_db_t *db = compile_policy();
	char *buf = NULL;
	size_t len = 0;

	CU_ASSERT_FATAL(cil_filecons_to_string(db, &buf, &len) == SEPOL_OK);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	CU_ASSERT_STRING_EQUAL(buf, "/a\tu:r:t:s0\n"
				    "/b\tu:r:t:s0-s1:c0\n"
				    "/c\tu:r:t:s0-s1\n");
	CU_ASSERT_EQUAL(len, strlen(buf));

	free(buf);
	cil_db_destroy(&db);
}

static void test_cil_empty_cats_selinuxusers(void)
{
	cil_db_t *db = compile_policy();
	char *buf = NULL;
	size_t len = 0;

	CU_ASSERT_FATAL(cil_selinuxusers_to_string(db, &buf, &len) == SEPOL_OK);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	CU_ASSERT_STRING_EQUAL(buf, "alice:u:s0-s1:c0\n");
	CU_ASSERT_EQUAL(len, strlen(buf));

	free(buf);
	cil_db_destroy(&db);
}

static void test_cil_empty_cats_policy_conf(void)
{
	cil_db_t *db = compile_policy();
	char *buf = NULL;
	size_t len = 0;
	FILE *out;

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	cil_write_policy_conf(out, db);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "level s0;\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "level s1:c0.c1;\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, " level s0 range s0 - s1:c0.c1;\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "portcon tcp 80 u:r:t:s0 - s1\n"));

	free(buf);
	cil_db_destroy(&db);
}

int cil_empty_cats_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_empty_cats_filecons",
				test_cil_empty_cats_filecons)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_empty_cats_selinuxusers",
				test_cil_empty_cats_selinuxusers)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_empty_cats_policy_conf",
				test_cil_empty_cats_policy_conf)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
