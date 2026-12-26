#include "test-cil-call-ipaddr.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

#include <arpa/inet.h>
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
			   "(allow t self (file (read)))\n"
			   "(sidcontext kernel (u r t ((s0) (s0))))\n"
			   "(ipaddr addr 192.0.2.0)\n"
			   "(ipaddr mask 255.255.255.0)\n"
			   "(block net\n"
			   "  (ipaddr addr 198.51.0.0)\n"
			   "  (ipaddr mask 255.255.0.0)\n"
			   "  (ipaddr addr6 2001:db8::)\n"
			   "  (ipaddr mask6 ffff:ffff::))\n"
			   "(macro m ((ipaddr A) (ipaddr M))\n"
			   "  (nodecon A M (u r t ((s0) (s0)))))\n";

int cil_call_ipaddr_test_init(void)
{
	return 0;
}

int cil_call_ipaddr_test_cleanup(void)
{
	return 0;
}

static int compile_call(const char *call, sepol_policydb_t **sepol_db)
{
	cil_db_t *db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "call.cil", call, strlen(call));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	if (rc == SEPOL_OK)
		rc = cil_build_policydb(db, sepol_db);

	cil_db_destroy(&db);

	return rc;
}

/* The policy must hold exactly one node context, with this addr and mask. */
static void check_accepted(const char *call, int family, const char *addr,
			   const char *mask)
{
	sepol_policydb_t *sepol_db = NULL;
	const ocontext_t *c;
	char abuf[INET6_ADDRSTRLEN], mbuf[INET6_ADDRSTRLEN];

	CU_ASSERT_FATAL(compile_call(call, &sepol_db) == SEPOL_OK);

	if (family == AF_INET) {
		CU_ASSERT_PTR_NULL(sepol_db->p.ocontexts[OCON_NODE6]);
		c = sepol_db->p.ocontexts[OCON_NODE];
		CU_ASSERT_PTR_NOT_NULL_FATAL(c);
		inet_ntop(family, &c->u.node.addr, abuf, sizeof(abuf));
		inet_ntop(family, &c->u.node.mask, mbuf, sizeof(mbuf));
	} else {
		CU_ASSERT_PTR_NULL(sepol_db->p.ocontexts[OCON_NODE]);
		c = sepol_db->p.ocontexts[OCON_NODE6];
		CU_ASSERT_PTR_NOT_NULL_FATAL(c);
		inet_ntop(family, c->u.node6.addr, abuf, sizeof(abuf));
		inet_ntop(family, c->u.node6.mask, mbuf, sizeof(mbuf));
	}
	CU_ASSERT_STRING_EQUAL(abuf, addr);
	CU_ASSERT_STRING_EQUAL(mbuf, mask);
	CU_ASSERT_PTR_NULL(c->next);

	sepol_policydb_free(sepol_db);
}

static void check_rejected(const char *call)
{
	sepol_policydb_t *sepol_db = NULL;

	CU_ASSERT(compile_call(call, &sepol_db) != SEPOL_OK);

	sepol_policydb_free(sepol_db);
}

static void test_cil_call_ipaddr_name(void)
{
	check_accepted("(call m (addr mask))", AF_INET, "192.0.2.0",
		       "255.255.255.0");
}

static void test_cil_call_ipaddr_qualified_name(void)
{
	check_accepted("(call m (net.addr net.mask))", AF_INET, "198.51.0.0",
		       "255.255.0.0");
	check_accepted("(call m (.net.addr .mask))", AF_INET, "198.51.0.0",
		       "255.255.255.0");
	check_accepted("(call m (net.addr6 .net.mask6))", AF_INET6,
		       "2001:db8::", "ffff:ffff::");
}

static void test_cil_call_ipaddr_address(void)
{
	check_accepted("(call m (203.0.113.0 mask))", AF_INET, "203.0.113.0",
		       "255.255.255.0");
	check_accepted("(call m (fd00:: ff00::))", AF_INET6,
		       "fd00::", "ff00::");
	check_accepted("(call m (::ffff:192.0.2.0 ffff::))", AF_INET6,
		       "::ffff:192.0.2.0", "ffff::");
}

static void test_cil_call_ipaddr_enclosed_address(void)
{
	check_accepted("(call m ((203.0.113.0) mask))", AF_INET, "203.0.113.0",
		       "255.255.255.0");
	check_accepted("(call m (addr (255.255.255.128)))", AF_INET,
		       "192.0.2.0", "255.255.255.128");
	check_accepted("(call m ((fd00::) (ff00::)))", AF_INET6,
		       "fd00::", "ff00::");
}

static void test_cil_call_ipaddr_invalid(void)
{
	check_rejected("(call m (() mask))");
	check_rejected("(call m ((()) mask))");
	check_rejected("(call m (((203.0.113.0)) mask))");
	check_rejected("(call m ((203.0.113.0 203.0.113.1) mask))");
	check_rejected("(call m ((addr) mask))");
	check_rejected("(call m ((net.addr) mask))");
	check_rejected("(call m (203.0.113 mask))");
	check_rejected("(call m (net.missing mask))");
}

int cil_call_ipaddr_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_call_ipaddr_name",
				test_cil_call_ipaddr_name)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_call_ipaddr_qualified_name",
				test_cil_call_ipaddr_qualified_name)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_call_ipaddr_address",
				test_cil_call_ipaddr_address)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_call_ipaddr_enclosed_address",
				test_cil_call_ipaddr_enclosed_address)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_call_ipaddr_invalid",
				test_cil_call_ipaddr_invalid)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
