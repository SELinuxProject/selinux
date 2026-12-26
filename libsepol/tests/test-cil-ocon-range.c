#include "test-cil-ocon-range.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>
#include <sepol/policydb/policydb.h>

#include <stdio.h>
#include <string.h>

extern int mls;

static const char *const base_policy =
	"(class file (read)) (classorder (file)) "
	"(sid kernel) (sidorder (kernel)) "
	"(category c0) (categoryorder (c0)) "
	"(sensitivity s0) (sensitivityorder (s0)) "
	"(sensitivitycategory s0 (c0)) "
	"(user u) (role r) (type t) "
	"(userrole u r) (roletype r t) "
	"(userlevel u (s0)) (userrange u ((s0) (s0))) "
	"(sidcontext kernel (u r t ((s0) (s0)))) "
	"(allow t self (file (read))) ";

static char messages[1024];
static int capture;
static int xen;

/* Collect the compiler messages of this suite, pass on all others. */
static void log_handler(__attribute__((unused)) int lvl, const char *msg)
{
	size_t len = strlen(messages);

	if (!capture) {
		fprintf(stderr, "%s", msg);
		return;
	}

	snprintf(messages + len, sizeof(messages) - len, "%s", msg);
}

int cil_ocon_range_test_init(void)
{
	cil_set_log_handler(log_handler);
	return 0;
}

int cil_ocon_range_test_cleanup(void)
{
	return 0;
}

/*
 * Compile the base policy plus one "(<rule> <value> <context>)" statement.
 * Returns the binary policy, or NULL if the statement was refused.
 */
static sepol_policydb_t *compile_policy(const char *rule, const char *value)
{
	char text[1024];
	cil_db_t *db;
	sepol_policydb_t *pdb = NULL;
	int n;

	n = snprintf(text, sizeof(text), "%s(%s %s (u r t ((s0) (s0))))",
		     base_policy, rule, value);
	CU_ASSERT_FATAL(n > 0 && (size_t)n < sizeof(text));

	messages[0] = '\0';
	capture = 1;
	cil_db_init(&db);
	cil_set_mls(db, mls);
	if (xen)
		cil_set_target_platform(db, SEPOL_TARGET_XEN);
	if (cil_add_file(db, "test.cil", text, (size_t)n) != SEPOL_OK ||
	    cil_compile(db) != SEPOL_OK ||
	    cil_build_policydb(db, &pdb) != SEPOL_OK)
		pdb = NULL;
	cil_db_destroy(&db);
	capture = 0;

	return pdb;
}

static void check_rejected(const char *rule, const char *value,
			   const char *message)
{
	sepol_policydb_t *pdb = compile_policy(rule, value);

	CU_ASSERT_PTR_NULL(pdb);
	CU_ASSERT_PTR_NOT_NULL(strstr(messages, message));
	sepol_policydb_free(pdb);
}

/*
 * The binary policy stores a pkey in 16 bits: a larger value must be refused
 * instead of being truncated to another pkey, and so must a reversed range,
 * which libsepol does not read back.
 */
static void test_cil_ibpkeycon_range(void)
{
	static const char *const rule = "ibpkeycon fe80::";
	sepol_policydb_t *pdb;
	const ocontext_t *c;

	check_rejected(rule, "65536", "Invalid ibpkey range 65536-65536");
	check_rejected(rule, "65537", "Invalid ibpkey range 65537-65537");
	check_rejected(rule, "0x10001", "Invalid ibpkey range 65537-65537");
	check_rejected(rule, "(1 65536)", "Invalid ibpkey range 1-65536");
	check_rejected(rule, "(65537 131071)",
		       "Invalid ibpkey range 65537-131071");
	check_rejected(rule, "(5 4)", "Invalid ibpkey range 5-4");

	pdb = compile_policy(rule, "0xffff");
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	c = pdb->p.ocontexts[OCON_IBPKEY];
	CU_ASSERT_PTR_NOT_NULL_FATAL(c);
	CU_ASSERT_EQUAL(c->u.ibpkey.low_pkey, 0xffff);
	CU_ASSERT_EQUAL(c->u.ibpkey.high_pkey, 0xffff);
	CU_ASSERT_PTR_NULL(c->next);
	sepol_policydb_free(pdb);

	pdb = compile_policy(rule, "(0 65535)");
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	c = pdb->p.ocontexts[OCON_IBPKEY];
	CU_ASSERT_PTR_NOT_NULL_FATAL(c);
	CU_ASSERT_EQUAL(c->u.ibpkey.low_pkey, 0);
	CU_ASSERT_EQUAL(c->u.ibpkey.high_pkey, 0xffff);
	CU_ASSERT_PTR_NULL(c->next);
	sepol_policydb_free(pdb);
}

/*
 * The binary policy stores an end port number in 8 bits and port 0 is not
 * valid: anything outside of 1-255 must be refused instead of being truncated
 * to another port or written to a policy that libsepol does not read back.
 */
static void test_cil_ibendportcon_port(void)
{
	static const char *const rule = "ibendportcon mlx5_0";
	sepol_policydb_t *pdb;
	const ocontext_t *c;

	check_rejected(rule, "0", "Invalid ibendport port 0");
	check_rejected(rule, "256", "Invalid ibendport port 256");
	check_rejected(rule, "257", "Invalid ibendport port 257");

	pdb = compile_policy(rule, "1");
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	c = pdb->p.ocontexts[OCON_IBENDPORT];
	CU_ASSERT_PTR_NOT_NULL_FATAL(c);
	CU_ASSERT_EQUAL(c->u.ibendport.port, 1);
	CU_ASSERT_PTR_NULL(c->next);
	sepol_policydb_free(pdb);

	pdb = compile_policy(rule, "255");
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	c = pdb->p.ocontexts[OCON_IBENDPORT];
	CU_ASSERT_PTR_NOT_NULL_FATAL(c);
	CU_ASSERT_EQUAL(c->u.ibendport.port, 255);
	CU_ASSERT_PTR_NULL(c->next);
	sepol_policydb_free(pdb);
}

/*
 * libsepol does not read a policy back that has a Xen I/O memory or I/O port
 * range whose end is below its start, so such a range must be refused.
 */
static void test_cil_xen_ranges(void)
{
	sepol_policydb_t *pdb;
	const ocontext_t *c;

	xen = 1;

	check_rejected("iomemcon", "(0xfebff 0xfebe0)",
		       "Invalid iomem range 0xfebff-0xfebe0");
	check_rejected("ioportcon", "(0x3ff 0x3f8)",
		       "Invalid ioport range 0x3ff-0x3f8");

	pdb = compile_policy("iomemcon", "(0xfebe0 0xfebff)");
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	c = pdb->p.ocontexts[OCON_XEN_IOMEM];
	CU_ASSERT_PTR_NOT_NULL_FATAL(c);
	CU_ASSERT_EQUAL(c->u.iomem.low_iomem, 0xfebe0);
	CU_ASSERT_EQUAL(c->u.iomem.high_iomem, 0xfebff);
	CU_ASSERT_PTR_NULL(c->next);
	sepol_policydb_free(pdb);

	pdb = compile_policy("iomemcon", "0xfebe0");
	CU_ASSERT_PTR_NOT_NULL(pdb);
	sepol_policydb_free(pdb);

	pdb = compile_policy("ioportcon", "(0x3f8 0x3ff)");
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	c = pdb->p.ocontexts[OCON_XEN_IOPORT];
	CU_ASSERT_PTR_NOT_NULL_FATAL(c);
	CU_ASSERT_EQUAL(c->u.ioport.low_ioport, 0x3f8);
	CU_ASSERT_EQUAL(c->u.ioport.high_ioport, 0x3ff);
	CU_ASSERT_PTR_NULL(c->next);
	sepol_policydb_free(pdb);

	pdb = compile_policy("ioportcon", "0x3f8");
	CU_ASSERT_PTR_NOT_NULL(pdb);
	sepol_policydb_free(pdb);

	xen = 0;
}

int cil_ocon_range_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_ibpkeycon_range",
				test_cil_ibpkeycon_range)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_ibendportcon_port",
				test_cil_ibendportcon_port)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_xen_ranges", test_cil_xen_ranges)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
