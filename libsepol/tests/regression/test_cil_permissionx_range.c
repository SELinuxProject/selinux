#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/policydb.h>

/* What becomes of a policy, other than the values that it allows. */
#define INVALID_RANGE (-1) /* not compiled: a range is the wrong way round */
#define NEVERALLOW (-2) /* compiled, but a neverallowx rule is violated */

static char reported[64];

static void log_handler(__attribute__((unused)) int lvl, const char *msg)
{
	if (!strncmp(msg, "Invalid permissionx range", 25))
		snprintf(reported, sizeof(reported), "%s", msg);
}

/* Mark the ioctl and nlmsg values that the allowx rules of a table allow. */
static void collect(const avtab_t *avtab, unsigned char *values)
{
	const avtab_extended_perms_t *xperms;
	avtab_ptr_t node;
	uint32_t i, v;

	for (i = 0; i < avtab->nslot; i++) {
		for (node = avtab->htable[i]; node; node = node->next) {
			if (!(node->key.specified & AVTAB_XPERMS_ALLOWED))
				continue;
			xperms = node->datum.xperms;
			for (v = 0; v <= 0xffff; v++) {
				if (xperms->specified ==
				    AVTAB_XPERMS_IOCTLDRIVER) {
					if (xperm_test(v >> 8, xperms->perms))
						values[v] = 1;
				} else if (xperms->driver == v >> 8 &&
					   xperm_test(v & 0xff,
						      xperms->perms)) {
					values[v] = 1;
				}
			}
		}
	}
}

/*
 * Compile a policy that allows app_t every ioctl on dev_t and every nlmsg on
 * itself, plus the given rules. Returns the number of values that the allowx
 * rules of the binary policy allow, which must then be the values from
 * @first on, or why there is no policy. @range is what the message about a
 * range that is the wrong way round has to name.
 */
static int check(const char *rules, uint16_t first, const char *range)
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
		"(boolean b true) ";
	static unsigned char values[0x10000];
	char text[2048], message[sizeof(reported)];
	cil_db_t *db;
	sepol_policydb_t *policy = NULL;
	uint32_t value;
	int n, count = 0;

	n = snprintf(text, sizeof(text), "%s%s", base, rules);
	assert(n > 0 && (size_t)n < sizeof(text));
	reported[0] = '\0';
	cil_db_init(&db);
	assert(cil_add_file(db, "permissionx-range.cil", text, (size_t)n) == 0);
	if (cil_compile(db) != 0) {
		snprintf(message, sizeof(message),
			 "Invalid permissionx range %s\n", range);
		if (strcmp(reported, message))
			fprintf(stderr, "%s: expected %sgot %s\n", rules,
				message, reported);
		assert(!strcmp(reported, message));
		count = INVALID_RANGE;
	} else if (cil_build_policydb(db, &policy) != 0) {
		assert(!reported[0]);
		count = NEVERALLOW;
	} else {
		assert(!reported[0]);
		memset(values, 0, sizeof(values));
		collect(&policy->p.te_avtab, values);
		collect(&policy->p.te_cond_avtab, values);
		for (value = 0; value <= 0xffff; value++) {
			if (!values[value])
				continue;
			/* one run of values, which starts at @first */
			assert(value == (uint32_t)first + count);
			count++;
		}
		sepol_policydb_free(policy);
	}
	cil_db_destroy(&db);
	return count;
}

#define RULE(kind, set) "(" kind " app_t dev_t (ioctl chr_file (" set ")))"
#define ALLOWX(set) RULE("allowx", set)
#define NEVER(set) RULE("neverallowx", set)
#define SWAPPED "range 0x6420 0x6400"

int main(void)
{
	static const char *const kinds[] = { "allowx", "auditallowx",
					     "dontauditx", "neverallowx" };
	char rules[256];
	size_t i;

	cil_set_log_handler(log_handler);

	/* Without an allowx rule in the policy, every ioctl is allowed. */
	assert(check("", 0, "") == 0);
	assert(check(ALLOWX("range 0x6400 0x6420"), 0x6400, "") == 33);
	assert(check(ALLOWX("range 0x6410 0x6410"), 0x6410, "") == 1);
	assert(check(ALLOWX("range 0 65535"), 0, "") == 0x10000);
	/* A neverallowx rule with a range checks the values of the range. */
	assert(check(ALLOWX("0x6410") NEVER("range 0x6500 0x65ff"), 0x6410,
		     "") == 1);
	assert(check(ALLOWX("0x6410") NEVER("range 0x6400 0x6420"), 0, "") ==
	       NEVERALLOW);
	/* A macro that is not called is not looked at. */
	assert(check("(macro m () " ALLOWX(SWAPPED) ")", 0, "") == 0);

	/*
	 * A range that is the wrong way round is not the empty set: that
	 * would be a rule that is left out, a neverallowx rule that checks
	 * nothing, and every value where the range is excluded.
	 */
	for (i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
		snprintf(rules, sizeof(rules),
			 "(%s app_t dev_t (ioctl chr_file (" SWAPPED ")))",
			 kinds[i]);
		assert(check(rules, 0, "0x6420 0x6400") == INVALID_RANGE);
		snprintf(rules, sizeof(rules),
			 "(permissionx swapped (ioctl chr_file (" SWAPPED ")))"
			 "(%s app_t dev_t swapped)",
			 kinds[i]);
		assert(check(rules, 0, "0x6420 0x6400") == INVALID_RANGE);
	}
	assert(check("(permissionx unused (ioctl chr_file (" SWAPPED ")))", 0,
		     "0x6420 0x6400") == INVALID_RANGE);
	assert(check(ALLOWX("not (" SWAPPED ")"), 0, "0x6420 0x6400") ==
	       INVALID_RANGE);
	assert(check(ALLOWX("and (range 0x6400 0x6420) "
			    "(not (range 0x6410 0x6405))"),
		     0, "0x6410 0x6405") == INVALID_RANGE);
	assert(check(ALLOWX("range 65535 0"), 0, "65535 0") == INVALID_RANGE);
	assert(check("(allowx app_t self (nlmsg netlink_socket "
		     "(range 0x20 0x10)))",
		     0, "0x20 0x10") == INVALID_RANGE);
	assert(check("(booleanif b (true " ALLOWX(SWAPPED) "))", 0,
		     "0x6420 0x6400") == INVALID_RANGE);
	assert(check("(macro m () " ALLOWX(SWAPPED) ") (call m)", 0,
		     "0x6420 0x6400") == INVALID_RANGE);

	puts("cil permissionx range: 15 rejections and 7 controls passed");
	return 0;
}
