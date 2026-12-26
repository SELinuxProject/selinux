#include "test-get-user-sids.h"

#include "helpers.h"

#include <sepol/policydb/context.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>
#include <sepol/policydb/services.h>
#include <sepol/policydb/sidtab.h>

#include <stdint.h>
#include <stdlib.h>

extern int mls;

int get_user_sids_test_init(void)
{
	return 0;
}

int get_user_sids_test_cleanup(void)
{
	return 0;
}

/*
 * Fill the part of the stack that the next call is going to use with
 * pointers to a category node, so that an MLS range which is left
 * uninitialised there reads as a valid but non-empty one instead of
 * happening to be all zeroes.
 */
static __attribute__((noinline)) void scribble_on_stack(void)
{
	static ebitmap_node_t node = { .startbit = 0, .map = 1, .next = NULL };
	volatile uintptr_t words[512];
	size_t i;

	for (i = 0; i < sizeof(words) / sizeof(words[0]); i++)
		words[i] = (uintptr_t)&node;
}

/*
 * The contexts computed by sepol_get_user_sids() are added to the SID table.
 * Without MLS nothing sets their range, so it has to be empty rather than
 * whatever was on the stack; with MLS it is derived from the user and the
 * source context.
 */
static void test_get_user_sids_range(void)
{
	policydb_t basemod, expanded, kernel;
	sidtab_t sidtab;
	sepol_security_id_t fromsid, *sids = NULL, *sids2 = NULL;
	uint32_t nel = 0, nel2 = 0;
	const context_struct_t *fromcon, *con;
	const user_datum_t *user;
	const role_datum_t *role;
	const type_datum_t *type;
	char username[] = "sys_user";
	void *image = NULL;
	size_t len = 0;
	int l, rc;

	if (test_load_policy(&basemod, POLICY_BASE, mls, "test-get-user-sids",
			     "transition.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &basemod, &expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	/* Reading the binary policy is what sets up the process class. */
	if (policydb_to_image(NULL, &expanded, &image, &len))
		CU_FAIL_FATAL("Failed to write policy");

	if (policydb_init(&kernel))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (policydb_from_image(NULL, image, len, &kernel))
		CU_FAIL_FATAL("Failed to read policy");

	if (policydb_load_isids(&kernel, &sidtab))
		CU_FAIL_FATAL("Failed to load initial SIDs");

	sepol_set_policydb(&kernel);
	sepol_set_sidtab(&sidtab);

	user = hashtab_search(kernel.p_users.table, "sys_user");
	CU_ASSERT_PTR_NOT_NULL_FATAL(user);
	role = hashtab_search(kernel.p_roles.table, "sys_role");
	CU_ASSERT_PTR_NOT_NULL_FATAL(role);
	type = hashtab_search(kernel.p_types.table, "reachable_t");
	CU_ASSERT_PTR_NOT_NULL_FATAL(type);

	/* The kernel initial SID is the only one the policy defines. */
	CU_ASSERT_PTR_NOT_NULL_FATAL(kernel.ocontexts[OCON_ISID]);
	fromsid = kernel.ocontexts[OCON_ISID]->sid[0];
	fromcon = sepol_sidtab_search(&sidtab, fromsid);
	CU_ASSERT_PTR_NOT_NULL_FATAL(fromcon);

	scribble_on_stack();
	rc = sepol_get_user_sids(fromsid, username, &sids, &nel);
	CU_ASSERT_EQUAL_FATAL(rc, 0);
	CU_ASSERT_EQUAL_FATAL(nel, 1);
	CU_ASSERT_NOT_EQUAL(sids[0], fromsid);

	con = sepol_sidtab_search(&sidtab, sids[0]);
	CU_ASSERT_PTR_NOT_NULL_FATAL(con);
	CU_ASSERT_EQUAL(con->user, user->s.value);
	CU_ASSERT_EQUAL(con->role, role->s.value);
	CU_ASSERT_EQUAL(con->type, type->s.value);
	if (mls) {
		CU_ASSERT(mls_context_cmp(con, fromcon));
	} else {
		for (l = 0; l < 2; l++) {
			CU_ASSERT_EQUAL(con->range.level[l].sens, 0);
			CU_ASSERT(ebitmap_is_empty(&con->range.level[l].cat));
		}
	}

	/* The same context must be found again, not added once more. */
	scribble_on_stack();
	rc = sepol_get_user_sids(fromsid, username, &sids2, &nel2);
	CU_ASSERT_EQUAL_FATAL(rc, 0);
	CU_ASSERT_EQUAL_FATAL(nel2, 1);
	CU_ASSERT_EQUAL(sids2[0], sids[0]);

	free(sids);
	free(sids2);
	sepol_sidtab_destroy(&sidtab);
	policydb_destroy(&kernel);
	free(image);
	policydb_destroy(&expanded);
	policydb_destroy(&basemod);
}

int get_user_sids_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "get_user_sids_range",
				test_get_user_sids_range)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
