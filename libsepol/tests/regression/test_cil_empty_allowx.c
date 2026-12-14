#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/policydb.h>

#define REJECTED (-1)

static int empty_allowx_reported;

static void log_handler(__attribute__((unused)) int lvl, const char *msg)
{
	if (strstr(msg, "No extended permissions in allowx rule"))
		empty_allowx_reported = 1;
}

static int count_allowx(const avtab_t *avtab)
{
	avtab_ptr_t node;
	uint32_t i;
	int count = 0;

	for (i = 0; i < avtab->nslot; i++) {
		for (node = avtab->htable[i]; node; node = node->next) {
			if (node->key.specified & AVTAB_XPERMS_ALLOWED)
				count++;
		}
	}
	return count;
}

/*
 * Compile a policy that allows app_t every ioctl on dev_t and every nlmsg on
 * itself, plus the given rules. Check the number of allowx rules in the
 * binary policy, or that an allowx rule was rejected for being empty.
 *
 * The permissionx "one" is 0x6400-0x6420 without 0x6400-0x641f, which leaves
 * 0x6420. "none" is narrowed by one more ioctl, which leaves nothing.
 */
static void check(const char *rules, int expected)
{
	const char *base =
		"(handleunknown deny) (mls false) "
		"(sid kernel) (sidorder (kernel)) "
		"(sensitivity s0) (sensitivityorder (s0)) "
		"(user system_u) (role test_r) (type app_t) (type dev_t) "
		"(userrole system_u test_r) "
		"(roletype test_r app_t) (roletype test_r dev_t) "
		"(userlevel system_u (s0)) (userrange system_u ((s0) (s0))) "
		"(sidcontext kernel (system_u test_r app_t ((s0) (s0)))) "
		"(class chr_file (read ioctl)) (class netlink_socket (nlmsg)) "
		"(classorder (chr_file netlink_socket)) "
		"(allow app_t dev_t (chr_file (read ioctl))) "
		"(allow app_t self (netlink_socket (nlmsg))) "
		"(boolean b true) "
		"(permissionx one (ioctl chr_file "
		"(and (range 0x6400 0x6420) (not (range 0x6400 0x641f))))) "
		"(permissionx none (ioctl chr_file "
		"(and (range 0x6400 0x6420) (not (range 0x6400 0x6420))))) "
		"(permissionx nl_none (nlmsg netlink_socket (not (all)))) ";
	char text[2048];
	cil_db_t *db;
	sepol_policydb_t *policy;
	int n, count = REJECTED;

	n = snprintf(text, sizeof(text), "%s%s", base, rules);
	assert(n > 0 && (size_t)n < sizeof(text));
	empty_allowx_reported = 0;
	cil_db_init(&db);
	assert(cil_add_file(db, "empty-allowx.cil", text, (size_t)n) == 0);
	if (cil_compile(db) == 0) {
		assert(!empty_allowx_reported);
		assert(cil_build_policydb(db, &policy) == 0);
		count = count_allowx(&policy->p.te_avtab) +
			count_allowx(&policy->p.te_cond_avtab);
		sepol_policydb_free(policy);
	} else {
		assert(empty_allowx_reported);
	}
	cil_db_destroy(&db);
	if (count != expected)
		fprintf(stderr, "%s: expected %d, got %d\n", rules, expected,
			count);
	assert(count == expected);
}

int main(void)
{
	cil_set_log_handler(log_handler);

	/* Without an allowx rule in the policy, every ioctl is allowed. */
	check("", 0);
	check("(allowx app_t dev_t one)", 1);
	check("(allowx app_t dev_t (ioctl chr_file (0x6420)))", 1);
	check("(booleanif b (true (allowx app_t dev_t one)))", 1);

	/* An empty allowx rule must not be left out like the one above. */
	check("(allowx app_t dev_t none)", REJECTED);
	check("(allowx app_t dev_t (ioctl chr_file (not (all))))", REJECTED);
	check("(allowx app_t dev_t (ioctl chr_file (and (1) (2))))", REJECTED);
	check("(allowx app_t self nl_none)", REJECTED);
	check("(booleanif b (true (allowx app_t dev_t none)))", REJECTED);
	check("(macro m () (allowx app_t dev_t none)) (call m)", REJECTED);

	/* Leaving these out of the policy does not allow anything. */
	check("(auditallowx app_t dev_t none)", 0);
	check("(dontauditx app_t dev_t none)", 0);
	check("(neverallowx app_t dev_t none)", 0);
	check("(macro m () (allowx app_t dev_t none))", 0);

	puts("cil empty allowx: 6 rejections and 8 controls passed");
	return 0;
}
