#include "test-cil-permx-classmap.h"

#include "helpers.h"

#include <sepol/cil/cil.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

static const char policy[] =
	"(class chr_file (ioctl))\n"
	"(class blk_file (ioctl))\n"
	"(classorder (chr_file blk_file))\n"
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
	"(type app_t)\n"
	"(roletype r app_t)\n"
	"(sidcontext kernel (u r app_t ((s0) (s0))))\n"
	"(type dev_t)\n"
	"(boolean b true)\n"
	"(classmap dev_files (use))\n"
	"(classmapping dev_files use (chr_file (ioctl)))\n"
	"(classmapping dev_files use (blk_file (ioctl)))\n"
	"(permissionx named (ioctl dev_files (0x5)))\n"
	"(allow app_t dev_t (dev_files (use)))\n"
	"(allowx app_t dev_t (ioctl dev_files (0x1)))\n"
	"(auditallowx app_t dev_t (ioctl dev_files (0x2)))\n"
	"(dontauditx app_t dev_t (ioctl dev_files (0x3)))\n"
	"(neverallowx app_t dev_t (ioctl dev_files (0x4)))\n"
	"(allowx app_t dev_t named)\n"
	"(booleanif b (true (allowx app_t dev_t (ioctl dev_files (0x6)))))\n"
	"(allowx app_t dev_t (ioctl chr_file (0x7)))\n";

static const char *const expected[] = {
	"\nallowxperm app_t dev_t : chr_file ioctl { 0x1 };\n",
	"\nallowxperm app_t dev_t : blk_file ioctl { 0x1 };\n",
	"\nauditallowxperm app_t dev_t : chr_file ioctl { 0x2 };\n",
	"\nauditallowxperm app_t dev_t : blk_file ioctl { 0x2 };\n",
	"\ndontauditxperm app_t dev_t : chr_file ioctl { 0x3 };\n",
	"\ndontauditxperm app_t dev_t : blk_file ioctl { 0x3 };\n",
	"\nneverallowxperm app_t dev_t : chr_file ioctl { 0x4 };\n",
	"\nneverallowxperm app_t dev_t : blk_file ioctl { 0x4 };\n",
	"\nallowxperm app_t dev_t : chr_file ioctl { 0x5 };\n",
	"\nallowxperm app_t dev_t : blk_file ioctl { 0x5 };\n",
	"\nallowxperm app_t dev_t : chr_file ioctl { 0x6 };\n",
	"\nallowxperm app_t dev_t : blk_file ioctl { 0x6 };\n",
	"\nallowxperm app_t dev_t : chr_file ioctl { 0x7 };\n",
};

int cil_permx_classmap_test_init(void)
{
	return 0;
}

int cil_permx_classmap_test_cleanup(void)
{
	return 0;
}

/*
 * policy.conf has no notion of a classmap: an extended permission rule whose
 * permissionx names one has to come out as one rule per class it maps to.
 */
static void test_cil_permx_classmap_policy_conf(void)
{
	cil_db_t *db = NULL;
	char *buf = NULL;
	size_t len = 0, i;
	FILE *out;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "policy.cil", policy, strlen(policy));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	cil_write_policy_conf(out, db);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	CU_ASSERT_PTR_NULL(strstr(buf, "dev_files"));
	for (i = 0; i < sizeof(expected) / sizeof(*expected); i++) {
		CU_ASSERT_PTR_NOT_NULL(strstr(buf, expected[i]));
	}
	CU_ASSERT_PTR_NULL(strstr(buf, "blk_file ioctl { 0x7 }"));

	free(buf);
	cil_db_destroy(&db);
}

int cil_permx_classmap_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_permx_classmap_policy_conf",
				test_cil_permx_classmap_policy_conf)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
