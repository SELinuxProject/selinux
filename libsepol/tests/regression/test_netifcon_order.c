#include <fnmatch.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb/policydb.h>

/* The general patterns are declared first, the compiler has to reorder. */
static const char policy_text[] =
	"(handleunknown deny) (mls false) (policycap netif_wildcard) "
	"(sid kernel) (sidorder (kernel)) "
	"(sensitivity s0) (sensitivityorder (s0)) "
	"(user system_u) (role test_r) (type test_t) "
	"(userrole system_u test_r) (roletype test_r test_t) "
	"(userlevel system_u (s0)) (userrange system_u ((s0) (s0))) "
	"(context test (system_u test_r test_t ((s0) (s0)))) "
	"(sidcontext kernel test) "
	"(class netif (ingress egress)) (classorder (netif)) "
	"(allow test_t self (netif (ingress))) "
	"(netifcon eth* test test) "
	"(netifcon eth?* test test) "
	"(netifcon eth*.100 test test) "
	"(netifcon eth?? test test) "
	"(netifcon eth? test test) "
	"(netifcon eth0 test test) "
	"(netifcon net* test test) "
	"(netifcon net*x test test) "
	"(netifcon net? test test) "
	"(netifcon netx* test test) ";

/*
 * The kernel labels an interface with the first netifcon entry that matches
 * its name, so that entry has to be the most specific of the matching ones.
 * fnmatch() stands in for the wildcard match ('*' and '?') of the kernel.
 */
static int check_first_match(const policydb_t *p, const char *sorted_by,
			     const char *interface, const char *expected)
{
	const ocontext_t *c;

	for (c = p->ocontexts[OCON_NETIF]; c; c = c->next) {
		if (fnmatch(c->u.name, interface, 0) == 0)
			break;
	}

	if (c && strcmp(c->u.name, expected) == 0)
		return 0;

	fprintf(stderr, "%s: %s is labeled by netifcon %s, expected %s\n",
		sorted_by, interface, c ? c->u.name : "(none)", expected);
	return 1;
}

static int check_order(const policydb_t *p, const char *sorted_by)
{
	int failed = 0;

	failed |= check_first_match(p, sorted_by, "eth", "eth*");
	failed |= check_first_match(p, sorted_by, "eth0", "eth0");
	failed |= check_first_match(p, sorted_by, "eth1", "eth?");
	failed |= check_first_match(p, sorted_by, "eth12", "eth??");
	failed |= check_first_match(p, sorted_by, "eth123", "eth?*");
	failed |= check_first_match(p, sorted_by, "eth0.100", "eth*.100");
	failed |= check_first_match(p, sorted_by, "eth12.100", "eth*.100");
	failed |= check_first_match(p, sorted_by, "net", "net*");
	failed |= check_first_match(p, sorted_by, "net0", "net?");
	failed |= check_first_match(p, sorted_by, "net0x", "net*x");
	failed |= check_first_match(p, sorted_by, "netx", "netx*");
	failed |= check_first_match(p, sorted_by, "netx0", "netx*");

	return failed;
}

int main(void)
{
	cil_db_t *db;
	sepol_policydb_t *policy;
	ocontext_t *c, *next, *reversed = NULL;
	int rc, failed;

	cil_db_init(&db);
	rc = cil_add_file(db, "test.cil", policy_text, strlen(policy_text));
	if (rc == 0)
		rc = cil_compile(db);
	if (rc == 0)
		rc = cil_build_policydb(db, &policy);
	if (rc) {
		fprintf(stderr, "failed to compile the test policy\n");
		return 1;
	}

	/* cil_post_netifcon_compare() */
	failed = check_order(&policy->p, "cil_compile");

	/* netif_data_cmp(), starting from the opposite order */
	for (c = policy->p.ocontexts[OCON_NETIF]; c; c = next) {
		next = c->next;
		c->next = reversed;
		reversed = c;
	}
	policy->p.ocontexts[OCON_NETIF] = reversed;
	if (policydb_sort_ocontexts(&policy->p)) {
		fprintf(stderr, "failed to sort the object contexts\n");
		return 1;
	}
	failed |= check_order(&policy->p, "policydb_sort_ocontexts");

	sepol_policydb_free(policy);
	cil_db_destroy(&db);

	if (failed)
		return 1;

	puts("netifcon order: the most specific pattern matches first");
	return 0;
}
