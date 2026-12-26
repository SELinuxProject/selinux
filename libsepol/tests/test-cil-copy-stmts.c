#include "test-cil-copy-stmts.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/hashtab.h>

#include <stdlib.h>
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
			   "(sensitivitycategory s0 (c0))\n"
			   "(levelrange low_high ((s0) (s0 (c0))))\n"
			   "(user u)\n"
			   "(role r)\n"
			   "(userrole u r)\n"
			   "(userlevel u (s0))\n"
			   "(userrange u low_high)\n"
			   "(type kernel_t)\n"
			   "(roletype r kernel_t)\n"
			   "(sidcontext kernel (u r kernel_t ((s0) (s0))))\n"
			   "(allow kernel_t self (file (read)))\n"
			   "(tunable on true)\n"
			   "(block shared)\n";

/* Three login mappings: two with an anonymous range, one with a named one. */
#define SEUSERS                                \
	"(selinuxuserdefault u ((s0) (s0)))\n" \
	"(selinuxuser alice u ((s0) (s0)))\n"  \
	"(selinuxuser bob u low_high)\n"

static const char seusers_std[] = "bob:u\n"
				  "alice:u\n"
				  "__default__:u\n";

static const char seusers_mls[] = "bob:u:s0-s0:c0\n"
				  "alice:u:s0-s0\n"
				  "__default__:u:s0-s0\n";

int cil_copy_stmts_test_init(void)
{
	return 0;
}

int cil_copy_stmts_test_cleanup(void)
{
	return 0;
}

static cil_db_t *compile(const char *cil)
{
	cil_db_t *db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "test.cil", cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	return db;
}

/* Besides kernel_t, the policy declares the listed types and no others. */
static void test_types(const char *cil, const char *const types[])
{
	cil_db_t *db = compile(cil);
	sepol_policydb_t *sepol_db = NULL;
	uint32_t i;
	int rc;

	rc = cil_build_policydb(db, &sepol_db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	for (i = 0; types[i]; i++) {
		CU_ASSERT_PTR_NOT_NULL(
			hashtab_search(sepol_db->p.p_types.table, types[i]));
	}
	CU_ASSERT_EQUAL(sepol_db->p.p_types.nprim, i + 1);

	sepol_policydb_free(sepol_db);
	cil_db_destroy(&db);
}

/* The login mappings of the policy are those of SEUSERS and no others. */
static void test_seusers(const char *cil)
{
	cil_db_t *db = compile(cil);
	char *seusers = NULL;
	size_t size;
	int rc;

	rc = cil_selinuxusers_to_string(db, &seusers, &size);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	CU_ASSERT_PTR_NOT_NULL_FATAL(seusers);
	CU_ASSERT_STRING_EQUAL(seusers, mls ? seusers_mls : seusers_std);

	free(seusers);
	cil_db_destroy(&db);
}

/*
 * An in-statement that runs before block inheritance takes effect once, at
 * the place it was written. Whatever it put into the template is inherited
 * along with the rest of the block.
 */
static void test_cil_copy_in_before_blockinherit(void)
{
	static const char *const types[] = { "shared.t", "a.sub.t", "b.sub.t",
					     NULL };

	test_types("(block tmpl\n"
		   "  (blockabstract tmpl)\n"
		   "  (block sub)\n"
		   "  (in sub (type t))\n"
		   "  (in shared (type t)))\n"
		   "(block a (blockinherit tmpl))\n"
		   "(block b (blockinherit tmpl))\n",
		   types);
}

/* No leftover of the applied in-statement is copied into the optional. */
static void test_cil_copy_in_before_blockinherit_optional(void)
{
	static const char *const types[] = { "shared.t", "a.t", NULL };

	test_types("(block tmpl\n"
		   "  (blockabstract tmpl)\n"
		   "  (type t)\n"
		   "  (in shared (type t)))\n"
		   "(block a (optional o (blockinherit tmpl)))\n",
		   types);
}

/*
 * An in-statement that runs after block inheritance takes effect in each
 * block inheriting the template, with the target looked up from there.
 */
static void test_cil_copy_in_after_blockinherit(void)
{
	static const char *const types[] = { "a.sub.t", "b.sub.t", NULL };

	test_types("(block tmpl\n"
		   "  (blockabstract tmpl)\n"
		   "  (in after sub (type t)))\n"
		   "(block a (block sub) (blockinherit tmpl))\n"
		   "(block b (block sub) (blockinherit tmpl))\n",
		   types);
}

/* In-statements of the branch that was not chosen have no effect. */
static void test_cil_copy_in_tunableif(void)
{
	static const char *const types[] = { "shared.t1", "a.sub.t1",
					     "a.sub.t2", NULL };

	test_types("(block tmpl\n"
		   "  (blockabstract tmpl)\n"
		   "  (block sub))\n"
		   "(block a (blockinherit tmpl))\n"
		   "(tunableif on\n"
		   "  (true\n"
		   "    (in shared (type t1))\n"
		   "    (in before tmpl.sub (type t1))\n"
		   "    (in after a.sub (type t2)))\n"
		   "  (false\n"
		   "    (in shared (type t3))))\n",
		   types);
}

static void test_cil_copy_selinuxuser_blockinherit(void)
{
	test_seusers("(block tmpl (blockabstract tmpl)\n" SEUSERS ")\n"
		     "(block a (blockinherit tmpl))\n");
}

static void test_cil_copy_selinuxuser_macro(void)
{
	test_seusers("(macro m ((user usr) (levelrange r1) (levelrange r2))\n"
		     "  (selinuxuserdefault usr r1)\n"
		     "  (selinuxuser alice usr ((s0) (s0)))\n"
		     "  (selinuxuser bob usr r2))\n"
		     "(call m (u ((s0) (s0)) low_high))\n");
}

static void test_cil_copy_selinuxuser_in(void)
{
	test_seusers("(in shared\n" SEUSERS ")\n");
}

static void test_cil_copy_selinuxuser_tunableif(void)
{
	test_seusers("(tunableif on (true\n" SEUSERS "))\n");
}

#define ADD_TEST(name)                                                \
	do {                                                          \
		if (NULL == CU_add_test(suite, #name, test_##name)) { \
			CU_cleanup_registry();                        \
			return CU_get_error();                        \
		}                                                     \
	} while (0)

int cil_copy_stmts_add_tests(CU_pSuite suite)
{
	ADD_TEST(cil_copy_in_before_blockinherit);
	ADD_TEST(cil_copy_in_before_blockinherit_optional);
	ADD_TEST(cil_copy_in_after_blockinherit);
	ADD_TEST(cil_copy_in_tunableif);
	ADD_TEST(cil_copy_selinuxuser_blockinherit);
	ADD_TEST(cil_copy_selinuxuser_macro);
	ADD_TEST(cil_copy_selinuxuser_in);
	ADD_TEST(cil_copy_selinuxuser_tunableif);
	return 0;
}
