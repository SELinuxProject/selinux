#include "test-module-to-cil-xen.h"

#include "helpers.h"
#include "parse_util.h"

#include <sepol/module_to_cil.h>
#include <sepol/policydb/link.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define POLICY "policies/test-module-to-cil/xen-devicetreecon.conf"

extern int mls;

int module_to_cil_xen_test_init(void)
{
	return 0;
}

int module_to_cil_xen_test_cleanup(void)
{
	return 0;
}

/*
 * Every Xen object context of a source policy must be written to CIL;
 * devicetreecon statements used to be left out without any message, so the
 * policy compiled from the CIL no longer labeled those device tree nodes.
 */
static void test_module_to_cil_xen_devicetreecon(void)
{
	policydb_t basemod;
	char *buf = NULL;
	size_t len = 0;
	FILE *out;

	/* test_load_policy() cannot select the Xen target platform */
	if (policydb_init(&basemod))
		CU_FAIL_FATAL("Failed to initialize policy");

	basemod.policy_type = POLICY_BASE;
	basemod.mls = mls;
	basemod.policyvers = MOD_POLICYDB_VERSION_MAX;
	policydb_set_target_platform(&basemod, SEPOL_TARGET_XEN);

	if (read_source_policy(&basemod, mls ? POLICY ".mls" : POLICY ".std",
			       "test-module-to-cil"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(sepol_module_policydb_to_cil(out, &basemod, 1) == 0);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	CU_ASSERT_PTR_NOT_NULL(strstr(
		buf, "(pcidevicecon 0xc800 (sys_user sys_role crypto_t ("));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf,
				      "(devicetreecon \"/soc/serial@1c28000\" "
				      "(sys_user sys_role serial_t ("));
	CU_ASSERT_PTR_NOT_NULL(strstr(buf,
				      "(devicetreecon \"/soc/crypto@30900000\" "
				      "(sys_user sys_role crypto_t ("));

	free(buf);
	policydb_destroy(&basemod);
}

int module_to_cil_xen_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "module_to_cil_xen_devicetreecon",
				test_module_to_cil_xen_devicetreecon)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
