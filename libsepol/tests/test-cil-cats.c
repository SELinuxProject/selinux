#include "test-cil-cats.h"

#include <sepol/cil/cil.h>

#include <stdlib.h>
#include <string.h>

/*
 * Every filecon and selinuxuser below lists its categories as a plain list,
 * i.e. without an operator, a range or a named category set.
 */
static const char cil_cats_policy[] =
	"(class file (read))\n"
	"(classorder (file))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(user u)\n"
	"(role r)\n"
	"(type t)\n"
	"(category c0)\n"
	"(category c1)\n"
	"(category c2)\n"
	"(categoryorder (c0 c1 c2))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(sensitivitycategory s0 (range c0 c2))\n"
	"(mls true)\n"
	"(allow t self (file (read)))\n"
	"(roletype r t)\n"
	"(userrole u r)\n"
	"(userlevel u (s0))\n"
	"(userrange u ((s0) (s0 (range c0 c2))))\n"
	"(sidcontext kernel (u r t ((s0) (s0))))\n"
	"(filecon \"/ordered\" any (u r t ((s0 (c0 c1)) (s0 (c0 c1)))))\n"
	"(filecon \"/reversed\" any (u r t ((s0 (c1 c0)) (s0 (c1 c0)))))\n"
	"(filecon \"/repeat\" any (u r t ((s0 (c0 c0 c1)) (s0 (c1 c0 c1)))))\n"
	"(filecon \"/range\" any (u r t ((s0 (c1 c0)) (s0 (c2 c0 c1 c2)))))\n"
	"(selinuxuser ordered u ((s0) (s0 (c0 c1))))\n"
	"(selinuxuser reversed u ((s0 (c1 c1)) (s0 (c1 c0))))\n";

int cil_cats_test_init(void)
{
	return 0;
}

int cil_cats_test_cleanup(void)
{
	return 0;
}

/*
 * A category list names a set: the policy and the kernel print s0:c0,c1 for
 * (s0 (c1 c0)) and for (s0 (c0 c0 c1)). file_contexts and seusers must be
 * written the same way, in categoryorder and without repetitions, because
 * their consumers compare these labels with the kernel's as strings.
 */
static void test_cil_cats_plain_list_canonical(void)
{
	cil_db_t *db = NULL;
	char *fc = NULL, *seusers = NULL;
	size_t fc_len = 0, seusers_len = 0;

	cil_db_init(&db);
	CU_ASSERT_PTR_NOT_NULL_FATAL(db);

	if (cil_add_file(db, "test-cil-cats.cil", cil_cats_policy,
			 strlen(cil_cats_policy)))
		CU_FAIL_FATAL("Failed to parse policy");

	if (cil_compile(db))
		CU_FAIL_FATAL("Failed to compile policy");

	if (cil_filecons_to_string(db, &fc, &fc_len))
		CU_FAIL_FATAL("Failed to write file contexts");
	CU_ASSERT_PTR_NOT_NULL_FATAL(fc);

	CU_ASSERT_PTR_NOT_NULL(strstr(fc, "/ordered\tu:r:t:s0:c0,c1\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(fc, "/reversed\tu:r:t:s0:c0,c1\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(fc, "/repeat\tu:r:t:s0:c0,c1\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(fc, "/range\tu:r:t:s0:c0,c1-s0:c0.c2\n"));

	if (cil_selinuxusers_to_string(db, &seusers, &seusers_len))
		CU_FAIL_FATAL("Failed to write seusers");
	CU_ASSERT_PTR_NOT_NULL_FATAL(seusers);

	CU_ASSERT_PTR_NOT_NULL(strstr(seusers, "ordered:u:s0-s0:c0,c1\n"));
	CU_ASSERT_PTR_NOT_NULL(strstr(seusers, "reversed:u:s0:c1-s0:c0,c1\n"));

	free(fc);
	free(seusers);
	cil_db_destroy(&db);
}

int cil_cats_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_cats_plain_list_canonical",
				test_cil_cats_plain_list_canonical)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
