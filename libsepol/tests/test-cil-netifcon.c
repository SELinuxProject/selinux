#include "test-cil-netifcon.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include <stdio.h>
#include <string.h>

extern int mls;

#define NAMED "c"
#define ANON "(u r t ((s0) (s0)))"

static const char base_policy[] = "(class file (read))\n"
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
				  "(context c " ANON ")\n"
				  "(sidcontext kernel c)\n"
				  "(allow t self (file (read)))\n";

int cil_netifcon_test_init(void)
{
	return 0;
}

int cil_netifcon_test_cleanup(void)
{
	return 0;
}

static int compile_netifcon(const char *name, const char *if_ctx,
			    const char *pkt_ctx)
{
	cil_db_t *db = NULL;
	char buf[128];
	int rc;

	rc = snprintf(buf, sizeof(buf), "(netifcon %s %s %s)\n", name, if_ctx,
		      pkt_ctx);
	CU_ASSERT_FATAL(rc > 0 && (size_t)rc < sizeof(buf));

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base_policy, strlen(base_policy));
	CU_ASSERT_EQUAL_FATAL(rc, SEPOL_OK);

	rc = cil_add_file(db, "netifcon.cil", buf, strlen(buf));
	CU_ASSERT_EQUAL_FATAL(rc, SEPOL_OK);

	rc = cil_compile(db);

	cil_db_destroy(&db);

	return rc;
}

/*
 * An interface name that consists only of a wildcard is invalid, no matter
 * whether the contexts of the statement are named or anonymous.
 */
static void test_cil_netifcon_wildcard_only(void)
{
	CU_ASSERT_EQUAL(compile_netifcon("eth0", NAMED, NAMED), SEPOL_OK);
	CU_ASSERT_EQUAL(compile_netifcon("eth0", ANON, ANON), SEPOL_OK);
	CU_ASSERT_EQUAL(compile_netifcon("eth*", NAMED, NAMED), SEPOL_OK);
	CU_ASSERT_EQUAL(compile_netifcon("eth?", ANON, ANON), SEPOL_OK);

	CU_ASSERT_EQUAL(compile_netifcon("*", NAMED, NAMED), SEPOL_ERR);
	CU_ASSERT_EQUAL(compile_netifcon("*", ANON, NAMED), SEPOL_ERR);
	CU_ASSERT_EQUAL(compile_netifcon("*", NAMED, ANON), SEPOL_ERR);
	CU_ASSERT_EQUAL(compile_netifcon("*", ANON, ANON), SEPOL_ERR);

	CU_ASSERT_EQUAL(compile_netifcon("?", NAMED, NAMED), SEPOL_ERR);
	CU_ASSERT_EQUAL(compile_netifcon("?", ANON, NAMED), SEPOL_ERR);
	CU_ASSERT_EQUAL(compile_netifcon("?", NAMED, ANON), SEPOL_ERR);
	CU_ASSERT_EQUAL(compile_netifcon("?", ANON, ANON), SEPOL_ERR);
}

int cil_netifcon_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_netifcon_wildcard_only",
				test_cil_netifcon_wildcard_only)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
