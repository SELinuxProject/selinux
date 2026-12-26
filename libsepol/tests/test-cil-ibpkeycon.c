#include "test-cil-ibpkeycon.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb/policydb.h>

#include <stdio.h>
#include <string.h>

extern int mls;

#define STORAGE_CON "(system_u object_r storage_pkey_t ((s0) (s0)))"
#define DEFAULT_CON "(system_u object_r default_pkey_t ((s0) (s0)))"

static const char *const base_policy =
	"(class infiniband_pkey (access))\n"
	"(classorder (infiniband_pkey))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(user system_u)\n"
	"(role object_r)\n"
	"(type storage_pkey_t)\n"
	"(type default_pkey_t)\n"
	"(category c0)\n"
	"(categoryorder (c0))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(sensitivitycategory s0 (c0))\n"
	"(allow storage_pkey_t default_pkey_t (infiniband_pkey (access)))\n"
	"(roletype object_r storage_pkey_t)\n"
	"(roletype object_r default_pkey_t)\n"
	"(userrole system_u object_r)\n"
	"(userlevel system_u (s0))\n"
	"(userrange system_u ((s0) (s0 (c0))))\n"
	"(sidcontext kernel " DEFAULT_CON ")\n";

/* Messages are only looked at while a test expects cil_compile() to fail. */
static int capture;
static unsigned int conflicts;

static void log_handler(__attribute__((unused)) int lvl, const char *msg)
{
	if (!capture)
		fprintf(stderr, "%s", msg);
	else if (strstr(msg, "Found conflicting ibpkeycon rules"))
		conflicts++;
}

int cil_ibpkeycon_test_init(void)
{
	cil_set_log_handler(log_handler);
	return 0;
}

int cil_ibpkeycon_test_cleanup(void)
{
	return 0;
}

/*
 * Compile the base policy with the given ibpkeycon statements the way
 * libsemanage does: a repeated statement is not an error, two statements that
 * give one subnet prefix and pkey range different contexts are.
 */
static int compile_policy(cil_db_t **db, const char *ibpkeycons)
{
	cil_db_init(db);
	cil_set_mls(*db, mls);
	cil_set_multiple_decls(*db, 1);

	if (cil_add_file(*db, "base.cil", base_policy, strlen(base_policy)))
		return -1;
	if (cil_add_file(*db, "ibpkeycon.cil", ibpkeycons, strlen(ibpkeycons)))
		return -1;

	return cil_compile(*db);
}

/*
 * The subnet prefix of an ibpkeycon statement is an IPv6 address, and it is
 * the address that ends up in the policy. Two contexts for one subnet prefix
 * and pkey are a conflict, however the prefix is spelled.
 */
static void test_cil_ibpkeycon_conflict(void)
{
	static const char *const ibpkeycons[] = {
		"(ibpkeycon fe80:: 0x8005 " STORAGE_CON ")\n"
		"(ibpkeycon fe80:: 0x8005 " DEFAULT_CON ")\n",

		"(ibpkeycon fe80:: 0x8005 " STORAGE_CON ")\n"
		"(ibpkeycon FE80:: 0x8005 " DEFAULT_CON ")\n",

		"(ibpkeycon FE80:: 0x8005 " STORAGE_CON ")\n"
		"(ibpkeycon fe80:0:0:0:: 0x8005 " DEFAULT_CON ")\n",

		"(ibpkeycon fe80:0000:: (1 0x10) " STORAGE_CON ")\n"
		"(ibpkeycon fe80:: (1 0x10) " DEFAULT_CON ")\n",
	};
	cil_db_t *db;
	size_t i;

	cil_set_log_level(CIL_WARN);
	capture = 1;

	for (i = 0; i < sizeof(ibpkeycons) / sizeof(ibpkeycons[0]); i++) {
		conflicts = 0;
		CU_ASSERT_NOT_EQUAL(compile_policy(&db, ibpkeycons[i]), 0);
		CU_ASSERT_EQUAL(conflicts, 1);
		cil_db_destroy(&db);
	}

	capture = 0;
	cil_set_log_level(CIL_ERR);
}

/*
 * One statement spelled in two ways is one statement, and a subnet prefix
 * with a different value is a different subnet prefix.
 */
static void test_cil_ibpkeycon_duplicate(void)
{
	cil_db_t *db;
	sepol_policydb_t *pdb = NULL;
	const ocontext_t *c;
	unsigned int count = 0;

	if (compile_policy(&db,
			   "(ibpkeycon fe80:: 0x8005 " STORAGE_CON ")\n"
			   "(ibpkeycon FE80:: 0x8005 " STORAGE_CON ")\n"
			   "(ibpkeycon fe80:0:0:0:: 0x8005 " STORAGE_CON ")\n"
			   "(ibpkeycon fe80:0:0:1:: 0x8005 " DEFAULT_CON ")\n"))
		CU_FAIL_FATAL("Failed to compile policy");
	if (cil_build_policydb(db, &pdb))
		CU_FAIL_FATAL("Failed to build policy");

	for (c = pdb->p.ocontexts[OCON_IBPKEY]; c; c = c->next)
		count++;
	CU_ASSERT_EQUAL(count, 2);

	sepol_policydb_free(pdb);
	cil_db_destroy(&db);
}

/*
 * The first entry that matches a pkey gives it its context, so for one subnet
 * prefix the narrower pkey range has to come first, however the prefix is
 * spelled.
 */
static void test_cil_ibpkeycon_order(void)
{
	cil_db_t *db;
	sepol_policydb_t *pdb = NULL;
	const ocontext_t *c;

	if (compile_policy(&db,
			   "(ibpkeycon FE80:: (0 0xffff) " DEFAULT_CON ")\n"
			   "(ibpkeycon fe80:: 0x8005 " STORAGE_CON ")\n"))
		CU_FAIL_FATAL("Failed to compile policy");
	if (cil_build_policydb(db, &pdb))
		CU_FAIL_FATAL("Failed to build policy");

	c = pdb->p.ocontexts[OCON_IBPKEY];
	CU_ASSERT_PTR_NOT_NULL_FATAL(c);
	CU_ASSERT_EQUAL(c->u.ibpkey.low_pkey, 0x8005);
	CU_ASSERT_EQUAL(c->u.ibpkey.high_pkey, 0x8005);

	c = c->next;
	CU_ASSERT_PTR_NOT_NULL_FATAL(c);
	CU_ASSERT_EQUAL(c->u.ibpkey.low_pkey, 0);
	CU_ASSERT_EQUAL(c->u.ibpkey.high_pkey, 0xffff);

	CU_ASSERT_PTR_NULL(c->next);

	sepol_policydb_free(pdb);
	cil_db_destroy(&db);
}

int cil_ibpkeycon_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_ibpkeycon_conflict",
				test_cil_ibpkeycon_conflict)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_ibpkeycon_duplicate",
				test_cil_ibpkeycon_duplicate)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_ibpkeycon_order",
				test_cil_ibpkeycon_order)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
