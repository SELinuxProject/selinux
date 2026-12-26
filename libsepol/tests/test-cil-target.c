#include "test-cil-target.h"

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
			   "(context ctx (u r t ((s0) (s0))))\n"
			   "(sidcontext kernel ctx)\n"
			   "(allow t self (file (read)))\n";

static const char selinux_contexts[] =
	"(portcon tcp 80 ctx)\n"
	"(netifcon eth0 ctx ctx)\n"
	"(nodecon (10.1.2.3) (255.255.255.255) ctx)\n"
	"(nodecon (2001:db8::) (ffff:ffff::) ctx)\n"
	"(fsuse xattr ext4 ctx)\n"
	"(genfscon proc \"/\" ctx)\n"
	"(ibpkeycon fe80:: (1 2) ctx)\n"
	"(ibendportcon mlx5_0 1 ctx)\n";

static const char xen_contexts[] = "(pirqcon 1 ctx)\n"
				   "(ioportcon (2 3) ctx)\n"
				   "(iomemcon (4 5) ctx)\n"
				   "(pcidevicecon 6 ctx)\n"
				   "(devicetreecon \"/path\" ctx)\n";

int cil_target_test_init(void)
{
	return 0;
}

int cil_target_test_cleanup(void)
{
	return 0;
}

static sepol_policydb_t *build(int target, int with_xen_contexts)
{
	cil_db_t *db = NULL;
	sepol_policydb_t *sepol_db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, target);
	if (target == SEPOL_TARGET_XEN)
		cil_set_policy_version(db, POLICYDB_XEN_VERSION_MAX);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "selinux.cil", selinux_contexts,
			  strlen(selinux_contexts));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	if (with_xen_contexts) {
		rc = cil_add_file(db, "xen.cil", xen_contexts,
				  strlen(xen_contexts));
		CU_ASSERT_FATAL(rc == SEPOL_OK);
	}
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_build_policydb(db, &sepol_db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	cil_db_destroy(&db);

	return sepol_db;
}

/* Expect exactly one object context in slot i of the policy and return it. */
static const ocontext_t *single(const policydb_t *p, unsigned int i)
{
	CU_ASSERT_PTR_NOT_NULL_FATAL(p->ocontexts[i]);
	CU_ASSERT_PTR_NULL(p->ocontexts[i]->next);

	return p->ocontexts[i];
}

/*
 * A Xen policy gives the slots of the SELinux object contexts to its own kinds
 * of objects: an IPv4 nodecon kept in its slot would come out a pcidevicecon.
 */
static void test_cil_target_xen_selinux_contexts(void)
{
	sepol_policydb_t *sepol_db = build(SEPOL_TARGET_XEN, 0);
	unsigned int i;

	for (i = OCON_XEN_ISID + 1; i < OCON_NUM; i++)
		CU_ASSERT_PTR_NULL(sepol_db->p.ocontexts[i]);
	CU_ASSERT_PTR_NULL(sepol_db->p.genfs);

	sepol_policydb_free(sepol_db);
}

static void test_cil_target_xen_all_contexts(void)
{
	sepol_policydb_t *sepol_db = build(SEPOL_TARGET_XEN, 1);
	const policydb_t *p = &sepol_db->p;
	unsigned int i;

	CU_ASSERT_EQUAL(single(p, OCON_XEN_PIRQ)->u.pirq, 1);
	CU_ASSERT_EQUAL(single(p, OCON_XEN_IOPORT)->u.ioport.low_ioport, 2);
	CU_ASSERT_EQUAL(single(p, OCON_XEN_IOMEM)->u.iomem.low_iomem, 4);
	CU_ASSERT_EQUAL(single(p, OCON_XEN_PCIDEVICE)->u.device, 6);
	CU_ASSERT_STRING_EQUAL(single(p, OCON_XEN_DEVICETREE)->u.name, "/path");
	for (i = OCON_XEN_DEVICETREE + 1; i < OCON_NUM; i++)
		CU_ASSERT_PTR_NULL(p->ocontexts[i]);
	CU_ASSERT_PTR_NULL(p->genfs);

	sepol_policydb_free(sepol_db);
}

static void test_cil_target_selinux_all_contexts(void)
{
	sepol_policydb_t *sepol_db = build(SEPOL_TARGET_SELINUX, 1);
	const policydb_t *p = &sepol_db->p;

	CU_ASSERT_PTR_NULL(p->ocontexts[OCON_FS]);
	CU_ASSERT_EQUAL(single(p, OCON_PORT)->u.port.low_port, 80);
	CU_ASSERT_STRING_EQUAL(single(p, OCON_NETIF)->u.name, "eth0");
	CU_ASSERT_EQUAL(single(p, OCON_NODE)->u.node.addr, htonl(0x0a010203));
	CU_ASSERT_STRING_EQUAL(single(p, OCON_FSUSE)->u.name, "ext4");
	CU_ASSERT_EQUAL(single(p, OCON_NODE6)->u.node6.addr[0],
			htonl(0x20010db8));
	CU_ASSERT_EQUAL(single(p, OCON_IBPKEY)->u.ibpkey.low_pkey, 1);
	CU_ASSERT_EQUAL(single(p, OCON_IBENDPORT)->u.ibendport.port, 1);
	CU_ASSERT_PTR_NOT_NULL(p->genfs);

	sepol_policydb_free(sepol_db);
}

int cil_target_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_target_xen_selinux_contexts",
				test_cil_target_xen_selinux_contexts)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_target_xen_all_contexts",
				test_cil_target_xen_all_contexts)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_target_selinux_all_contexts",
				test_cil_target_selinux_all_contexts)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
