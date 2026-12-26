#include "test-cil-policy-conf-xen.h"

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
			   "(sid xen)\n"
			   "(sidorder (xen))\n"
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
			   "(sidcontext xen ctx)\n";

int cil_policy_conf_xen_test_init(void)
{
	return 0;
}

int cil_policy_conf_xen_test_cleanup(void)
{
	return 0;
}

/*
 * Compile the base policy together with one Xen statement, have CIL write
 * the result out as a policy.conf and parse that file into p as a Xen policy
 * with the checkpolicy parser. Returns the one and only entry of the
 * requested ocontext list.
 */
static const ocontext_t *xen_roundtrip(policydb_t *p, const char *cil, int ocon)
{
	char filename[] = "cil-policy-conf.XXXXXX";
	cil_db_t *db = NULL;
	FILE *out;
	int fd, rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "xen.cil", cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	rc = policydb_init(p);
	CU_ASSERT_FATAL(rc == 0);
	p->policy_type = POLICY_BASE;
	p->mls = mls;
	p->policyvers = MOD_POLICYDB_VERSION_MAX;
	policydb_set_target_platform(p, SEPOL_TARGET_XEN);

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

	CU_ASSERT_PTR_NOT_NULL_FATAL(p->ocontexts[ocon]);
	CU_ASSERT_PTR_NULL(p->ocontexts[ocon]->next);

	return p->ocontexts[ocon];
}

static void test_cil_policy_conf_pirqcon(void)
{
	policydb_t p;
	const ocontext_t *c;

	c = xen_roundtrip(&p, "(pirqcon 33 ctx)\n", OCON_XEN_PIRQ);
	CU_ASSERT_EQUAL(c->u.pirq, 33);
	policydb_destroy(&p);
}

/* 0x1000 without its prefix still parses, as the decimal number 1000. */
static void test_cil_policy_conf_iomemcon(void)
{
	policydb_t p;
	const ocontext_t *c;

	c = xen_roundtrip(&p, "(iomemcon 0x1000 ctx)\n", OCON_XEN_IOMEM);
	CU_ASSERT_EQUAL(c->u.iomem.low_iomem, 0x1000);
	CU_ASSERT_EQUAL(c->u.iomem.high_iomem, 0x1000);
	policydb_destroy(&p);
}

static void test_cil_policy_conf_iomemcon_range(void)
{
	policydb_t p;
	const ocontext_t *c;

	c = xen_roundtrip(&p, "(iomemcon (0xa0000 0xfffffffffffffffe) ctx)\n",
			  OCON_XEN_IOMEM);
	CU_ASSERT_EQUAL(c->u.iomem.low_iomem, 0xa0000);
	CU_ASSERT_EQUAL(c->u.iomem.high_iomem, UINT64_C(0xfffffffffffffffe));
	policydb_destroy(&p);
}

static void test_cil_policy_conf_ioportcon(void)
{
	policydb_t p;
	const ocontext_t *c;

	c = xen_roundtrip(&p, "(ioportcon (0x3f8 0x3ff) ctx)\n",
			  OCON_XEN_IOPORT);
	CU_ASSERT_EQUAL(c->u.ioport.low_ioport, 0x3f8);
	CU_ASSERT_EQUAL(c->u.ioport.high_ioport, 0x3ff);
	policydb_destroy(&p);
}

static void test_cil_policy_conf_pcidevicecon(void)
{
	policydb_t p;
	const ocontext_t *c;

	c = xen_roundtrip(&p, "(pcidevicecon 0xc800 ctx)\n",
			  OCON_XEN_PCIDEVICE);
	CU_ASSERT_EQUAL(c->u.device, 0xc800);
	policydb_destroy(&p);
}

static void test_cil_policy_conf_devicetreecon(void)
{
	policydb_t p;
	const ocontext_t *c;

	c = xen_roundtrip(&p, "(devicetreecon \"/soc/uart@1c090000\" ctx)\n",
			  OCON_XEN_DEVICETREE);
	CU_ASSERT_STRING_EQUAL(c->u.name, "/soc/uart@1c090000");
	policydb_destroy(&p);
}

int cil_policy_conf_xen_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_policy_conf_pirqcon",
				test_cil_policy_conf_pirqcon)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_conf_iomemcon",
				test_cil_policy_conf_iomemcon)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_conf_iomemcon_range",
				test_cil_policy_conf_iomemcon_range)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_conf_ioportcon",
				test_cil_policy_conf_ioportcon)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_conf_pcidevicecon",
				test_cil_policy_conf_pcidevicecon)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_conf_devicetreecon",
				test_cil_policy_conf_devicetreecon)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
