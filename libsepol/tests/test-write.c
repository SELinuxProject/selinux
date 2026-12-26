#include "test-write.h"

#include "helpers.h"

#include <sepol/debug.h>
#include <sepol/handle.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

extern int mls;

struct ibcon_warnings {
	unsigned int ibpkey;
	unsigned int ibendport;
};

int write_test_init(void)
{
	return 0;
}

int write_test_cleanup(void)
{
	return 0;
}

#ifdef __GNUC__
__attribute__((format(printf, 3, 4)))
#endif
static void count_ibcon_warnings(void *varg, sepol_handle_t *handle,
				 const char *fmt, ...)
{
	struct ibcon_warnings *warnings = varg;
	char msg[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);

	if (sepol_msg_get_level(handle) != SEPOL_MSG_WARN)
		return;
	if (strstr(msg, "ibpkeycon"))
		warnings->ibpkey++;
	if (strstr(msg, "ibendportcon"))
		warnings->ibendport++;
}

/* Write the policy in the given version and count the InfiniBand warnings. */
static void write_policy(sepol_handle_t *handle, policydb_t *p,
			 unsigned int version, struct ibcon_warnings *warnings)
{
	struct policy_file pf;

	warnings->ibpkey = 0;
	warnings->ibendport = 0;

	policy_file_init(&pf);
	pf.type = PF_LEN;
	pf.handle = handle;

	p->policyvers = version;
	CU_ASSERT(policydb_write(p, &pf) == 0);
}

/*
 * ibpkeycon and ibendportcon statements cannot be represented in policies
 * older than POLICYDB_VERSION_INFINIBAND or base modules older than
 * MOD_POLICYDB_VERSION_INFINIBAND. Writing such a version drops them, which
 * must be reported, since the InfiniBand objects then become unlabeled.
 */
static void test_write_ibcon_discarded(void)
{
	policydb_t basemod, expanded;
	struct ibcon_warnings warnings;
	sepol_handle_t *handle;

	handle = sepol_handle_create();
	CU_ASSERT_PTR_NOT_NULL_FATAL(handle);
	sepol_msg_set_callback(handle, count_ibcon_warnings, &warnings);

	if (test_load_policy(&basemod, POLICY_BASE, mls, "test-write",
			     "ibcon.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	CU_ASSERT_PTR_NOT_NULL_FATAL(basemod.ocontexts[OCON_IBPKEY]);
	CU_ASSERT_PTR_NOT_NULL_FATAL(basemod.ocontexts[OCON_IBENDPORT]);

	write_policy(handle, &basemod, MOD_POLICYDB_VERSION_INFINIBAND,
		     &warnings);
	CU_ASSERT_EQUAL(warnings.ibpkey, 0);
	CU_ASSERT_EQUAL(warnings.ibendport, 0);

	write_policy(handle, &basemod, MOD_POLICYDB_VERSION_INFINIBAND - 1,
		     &warnings);
	CU_ASSERT_EQUAL(warnings.ibpkey, 1);
	CU_ASSERT_EQUAL(warnings.ibendport, 1);

	basemod.policyvers = MOD_POLICYDB_VERSION_MAX;
	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &basemod, &expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	CU_ASSERT_PTR_NOT_NULL_FATAL(expanded.ocontexts[OCON_IBPKEY]);
	CU_ASSERT_PTR_NOT_NULL_FATAL(expanded.ocontexts[OCON_IBENDPORT]);

	write_policy(handle, &expanded, POLICYDB_VERSION_INFINIBAND, &warnings);
	CU_ASSERT_EQUAL(warnings.ibpkey, 0);
	CU_ASSERT_EQUAL(warnings.ibendport, 0);

	write_policy(handle, &expanded, POLICYDB_VERSION_INFINIBAND - 1,
		     &warnings);
	CU_ASSERT_EQUAL(warnings.ibpkey, 1);
	CU_ASSERT_EQUAL(warnings.ibendport, 1);

	policydb_destroy(&basemod);
	policydb_destroy(&expanded);
	sepol_handle_destroy(handle);
}

int write_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "write_ibcon_discarded",
				test_write_ibcon_discarded)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
