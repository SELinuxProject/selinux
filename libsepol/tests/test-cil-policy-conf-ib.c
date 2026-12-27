#include "test-cil-policy-conf-ib.h"

#include "helpers.h"
#include "parse_util.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int mls;

static const char base[] = "(class resource (use))\n"
			   "(classorder (resource))\n"
			   "(sid kernel)\n"
			   "(sidorder (kernel))\n"
			   "(category c0)\n"
			   "(categoryorder (c0))\n"
			   "(sensitivity s0)\n"
			   "(sensitivityorder (s0))\n"
			   "(sensitivitycategory s0 (c0))\n"
			   "(mlsconstrain (resource (use)) (eq l1 l2))\n"
			   "(user u)\n"
			   "(role r)\n"
			   "(type t)\n"
			   "(userrole u r)\n"
			   "(roletype r t)\n"
			   "(userlevel u (s0))\n"
			   "(userrange u ((s0) (s0)))\n"
			   "(allow t self (resource (use)))\n"
			   "(context ctx (u r t ((s0) (s0))))\n"
			   "(sidcontext kernel ctx)\n";

int cil_policy_conf_ib_test_init(void)
{
	return 0;
}

int cil_policy_conf_ib_test_cleanup(void)
{
	return 0;
}

/*
 * Compile the base policy together with the given statements, have CIL
 * write the result out as a policy.conf and parse that file into p with the
 * checkpolicy parser.
 */
static void roundtrip(policydb_t *p, const char *cil)
{
	char filename[] = "cil-policy-conf.XXXXXX";
	cil_db_t *db = NULL;
	FILE *out;
	int fd, rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "ib.cil", cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	rc = policydb_init(p);
	CU_ASSERT_FATAL(rc == 0);
	p->policy_type = POLICY_BASE;
	p->mls = mls;
	p->policyvers = MOD_POLICYDB_VERSION_MAX;

	fd = mkstemp(filename);
	CU_ASSERT_FATAL(fd >= 0);
	out = fdopen(fd, "w");
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	cil_write_policy_conf(out, db);
	CU_ASSERT(fclose(out) == 0);
	cil_db_destroy(&db);

	rc = read_source_policy(p, filename, "cil-policy-conf");
	unlink(filename);
	CU_ASSERT_FATAL(rc == 0);
}

/* The one and only entry of a list of contexts */
static const ocontext_t *only(const policydb_t *p, int ocon)
{
	CU_ASSERT_PTR_NOT_NULL_FATAL(p->ocontexts[ocon]);
	CU_ASSERT_PTR_NULL(p->ocontexts[ocon]->next);

	return p->ocontexts[ocon];
}

static void test_cil_policy_conf_ibpkeycon(void)
{
	policydb_t p;
	const ocontext_t *c;

	roundtrip(&p, "(ibpkeycon fe80:: 7 ctx)\n");
	c = only(&p, OCON_IBPKEY);
	CU_ASSERT_EQUAL(c->u.ibpkey.low_pkey, 7);
	CU_ASSERT_EQUAL(c->u.ibpkey.high_pkey, 7);
	policydb_destroy(&p);
}

static void test_cil_policy_conf_ibpkeycon_range(void)
{
	policydb_t p;
	const ocontext_t *c;

	roundtrip(&p, "(ibpkeycon fe80:: (16 31) ctx)\n");
	c = only(&p, OCON_IBPKEY);
	CU_ASSERT_EQUAL(c->u.ibpkey.low_pkey, 16);
	CU_ASSERT_EQUAL(c->u.ibpkey.high_pkey, 31);
	policydb_destroy(&p);
}

/* InfiniBand statements next to those that checkpolicy reads before them */
static void test_cil_policy_conf_ib_order(void)
{
	policydb_t p;
	const ocontext_t *c;

	roundtrip(
		&p,
		"(portcon tcp 22 ctx)\n"
		"(netifcon eth0 ctx ctx)\n"
		"(nodecon (127.0.0.1) (255.255.255.255) ctx)\n"
		"(nodecon (::1) (ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff) ctx)\n"
		"(ibpkeycon fe80:: (16 31) ctx)\n"
		"(ibendportcon mlx5_0 1 ctx)\n");
	c = only(&p, OCON_PORT);
	CU_ASSERT_EQUAL(c->u.port.low_port, 22);
	c = only(&p, OCON_NETIF);
	CU_ASSERT_STRING_EQUAL(c->u.name, "eth0");
	only(&p, OCON_NODE);
	only(&p, OCON_NODE6);
	c = only(&p, OCON_IBPKEY);
	CU_ASSERT_EQUAL(c->u.ibpkey.low_pkey, 16);
	CU_ASSERT_EQUAL(c->u.ibpkey.high_pkey, 31);
	c = only(&p, OCON_IBENDPORT);
	CU_ASSERT_STRING_EQUAL(c->u.ibendport.dev_name, "mlx5_0");
	CU_ASSERT_EQUAL(c->u.ibendport.port, 1);
	policydb_destroy(&p);
}

/* An end port alone is read after the node contexts as well */
static void test_cil_policy_conf_ibendportcon(void)
{
	policydb_t p;
	const ocontext_t *c;

	roundtrip(&p, "(nodecon (127.0.0.1) (255.255.255.255) ctx)\n"
		      "(ibendportcon mlx5_0 2 ctx)\n");
	only(&p, OCON_NODE);
	c = only(&p, OCON_IBENDPORT);
	CU_ASSERT_STRING_EQUAL(c->u.ibendport.dev_name, "mlx5_0");
	CU_ASSERT_EQUAL(c->u.ibendport.port, 2);
	policydb_destroy(&p);
}

int cil_policy_conf_ib_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_policy_conf_ibpkeycon",
				test_cil_policy_conf_ibpkeycon)) {
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_conf_ibpkeycon_range",
				test_cil_policy_conf_ibpkeycon_range)) {
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_conf_ib_order",
				test_cil_policy_conf_ib_order)) {
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_conf_ibendportcon",
				test_cil_policy_conf_ibendportcon)) {
		return CU_get_error();
	}

	return 0;
}
