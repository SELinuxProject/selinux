#include "test-iface.h"

#include "helpers.h"

#include <sepol/context.h>
#include <sepol/interfaces.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>

#include <fnmatch.h>
#include <stdio.h>

extern int mls;

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

int iface_test_init(void)
{
	return 0;
}

int iface_test_cleanup(void)
{
	return 0;
}

static void load_policy(sepol_policydb_t *policy)
{
	policydb_t basemod;

	if (test_load_policy(&basemod, POLICY_BASE, mls, "test-iface",
			     "netifcon-order.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (policydb_init(&policy->p))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &basemod, &policy->p, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	policydb_destroy(&basemod);
}

static void modify_iface(sepol_policydb_t *policy, const char *name,
			 const char *type)
{
	char context[64];
	sepol_context_t *con = NULL;
	sepol_iface_t *iface = NULL;
	sepol_iface_key_t *key = NULL;

	snprintf(context, sizeof(context), "sys_user:sys_role:%s%s", type,
		 mls ? ":s0" : "");
	CU_ASSERT_FATAL(sepol_context_from_string(NULL, context, &con) == 0);
	CU_ASSERT_FATAL(sepol_iface_create(NULL, &iface) == 0);
	CU_ASSERT_FATAL(sepol_iface_set_name(NULL, iface, name) == 0);
	CU_ASSERT_FATAL(sepol_iface_set_ifcon(NULL, iface, con) == 0);
	CU_ASSERT_FATAL(sepol_iface_set_msgcon(NULL, iface, con) == 0);
	CU_ASSERT_FATAL(sepol_iface_key_extract(NULL, iface, &key) == 0);
	CU_ASSERT(sepol_iface_modify(NULL, policy, key, iface) == 0);

	sepol_iface_key_free(key);
	sepol_iface_free(iface);
	sepol_context_free(con);
}

/* The netifcon entry the kernel uses for an interface: the first match. */
static const ocontext_t *first_match(const sepol_policydb_t *policy,
				     const char *ifname)
{
	const ocontext_t *c;

	for (c = policy->p.ocontexts[OCON_NETIF]; c; c = c->next) {
		if (fnmatch(c->u.name, ifname, 0) == 0)
			break;
	}
	return c;
}

static void check_order(const sepol_policydb_t *policy)
{
	/*
	 * The expected entries, literal names first and then from the most
	 * to the least specific pattern, each with an interface it labels.
	 */
	static const struct {
		const char *name;
		const char *ifname;
	} order[] = {
		{ "eth0", "eth0" },   { "eth9", "eth9" }, { "wlan0", "wlan0" },
		{ "eth1*", "eth12" }, { "eth?", "eth5" }, { "eth*", "eth55" },
		{ "e*", "eno1" },
	};
	const ocontext_t *c = policy->p.ocontexts[OCON_NETIF];
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(order); i++) {
		CU_ASSERT_PTR_NOT_NULL_FATAL(c);
		CU_ASSERT_STRING_EQUAL(c->u.name, order[i].name);
		CU_ASSERT_PTR_EQUAL(first_match(policy, order[i].ifname), c);
		c = c->next;
	}
	CU_ASSERT_PTR_NULL(c);
}

/*
 * With the netif_wildcard policy capability the first matching netifcon entry
 * labels an interface. sepol_iface_modify() must therefore keep a more
 * specific name ahead of a less specific one, as the policy compilers do, in
 * whatever order the records are added. The entry for eth9 is in the policy.
 */
static void test_iface_modify_order(void)
{
	static const char *const names[][6] = {
		{ "eth0", "wlan0", "eth1*", "eth?", "eth*", "e*" },
		{ "e*", "eth*", "eth?", "eth1*", "wlan0", "eth0" },
		{ "eth*", "eth0", "e*", "eth1*", "wlan0", "eth?" },
	};
	sepol_policydb_t policy;
	const ocontext_t *c;
	uint32_t local_type;
	unsigned int i, j;

	for (i = 0; i < ARRAY_SIZE(names); i++) {
		load_policy(&policy);

		for (j = 0; j < ARRAY_SIZE(names[i]); j++)
			modify_iface(&policy, names[i][j], "netif_local_t");
		check_order(&policy);

		/* an existing name is replaced where it is */
		c = first_match(&policy, "eth0");
		CU_ASSERT_PTR_NOT_NULL_FATAL(c);
		local_type = c->context[0].type;
		c = first_match(&policy, "eth9");
		CU_ASSERT_PTR_NOT_NULL_FATAL(c);
		CU_ASSERT_NOT_EQUAL(c->context[0].type, local_type);
		modify_iface(&policy, "eth9", "netif_local_t");
		check_order(&policy);
		c = first_match(&policy, "eth9");
		CU_ASSERT_PTR_NOT_NULL_FATAL(c);
		CU_ASSERT_EQUAL(c->context[0].type, local_type);

		policydb_destroy(&policy.p);
	}
}

int iface_add_tests(CU_pSuite suite)
{
	if (NULL ==
	    CU_add_test(suite, "iface_modify_order", test_iface_modify_order)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
