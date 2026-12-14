#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/cil/cil.h>

#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))

/*
 * With multiple declarations allowed, two context rules for the same object
 * are merged if their contexts are the same and are a conflict otherwise.
 * Check that the categories of the contexts take part in that decision.
 */

static const char base[] =
	"(handleunknown deny) (mls true) "
	"(class file (read)) (classorder (file)) "
	"(sid kernel) (sidorder (kernel)) "
	"(sensitivity s0) (sensitivityorder (s0)) "
	"(category c0) (category c1) (category c2) (category c3) "
	"(categoryorder (c0 c1 c2 c3)) "
	"(categoryalias first) (categoryaliasactual first c0) "
	"(categoryset c0_c1 (c0 c1)) "
	"(sensitivitycategory s0 (range c0 c3)) "
	"(user test_u) (role test_r) (type test_t) "
	"(userrole test_u test_r) (roletype test_r test_t) "
	"(userlevel test_u (s0)) "
	"(userrange test_u ((s0) (s0 (range c0 c3)))) "
	"(sidcontext kernel (test_u test_r test_t ((s0) (s0)))) "
	"(allow test_t self (file (read))) ";

/* Each kind of context rule, written around the context */
static const char *const rules[][2] = {
	{ "(filecon \"/srv/payroll\" file ", ") " },
	{ "(portcon tcp 80 ", ") " },
	{ "(nodecon (10.0.0.1) (255.255.255.255) ", ") " },
	{ "(netifcon eth0 ", " (test_u test_r test_t ((s0) (s0)))) " },
	{ "(netifcon eth0 (test_u test_r test_t ((s0) (s0))) ", ") " },
	{ "(genfscon proc \"/payroll\" ", ") " },
	{ "(fsuse xattr ext4 ", ") " },
	{ "(ibpkeycon fe80:: 0x10 ", ") " },
	{ "(ibendportcon mlx5_0 1 ", ") " },
};

/* Levels in which the same categories are written in different ways */
static const char *const same[][2] = {
	{ "(s0 (c0 c1))", "(s0 (c1 c0))" },
	{ "(s0 (c0 c1))", "(s0 (c0 c1 c0))" },
	{ "(s0 (c0 c1))", "(s0 (range c0 c1))" },
	{ "(s0 (c0 c1))", "(s0 (c0_c1))" },
	{ "(s0 (c0 c1))", "(s0 (first c1))" },
	{ "(s0 (c2 c1 c0))", "(s0 (c0_c1 c2))" },
	{ "(s0 (c3 c2 c1 c0))", "(s0 (range c0 c3))" },
};

/* Levels with different categories */
static const char *const different[][2] = {
	{ "(s0 (c0 c1))", "(s0 (c0))" },
	{ "(s0 (c0 c1))", "(s0 (c1))" },
	{ "(s0 (c0))", "(s0 (c1))" },
	{ "(s0 (c0 c2))", "(s0 (c1 c2))" },
	{ "(s0 (c0 c1))", "(s0 (c1 c2))" },
	{ "(s0 (c1 c0))", "(s0 (range c0 c2))" },
	{ "(s0 (c0_c1))", "(s0 (first))" },
	{ "(s0 (c0_c1 c3))", "(s0 (c0_c1 c2))" },
	{ "(s0 (c0))", "(s0)" },
};

static char messages[4096];

static void keep_message(__attribute__((unused)) int lvl, const char *msg)
{
	size_t used = strlen(messages);

	snprintf(messages + used, sizeof(messages) - used, "%s", msg);
}

/*
 * Compile the base policy with one rule for each of the two levels, which is
 * the low level of both contexts if low is set and their high level if not.
 * Return the result of cil_compile() and the number of filecon rules left.
 */
static int compile(const char *const rule[2], const char *level1,
		   const char *level2, int low, unsigned int *filecons)
{
	const char *const levels[] = { level1, level2 };
	char text[4096];
	size_t used = strlen(base), i;
	cil_db_t *db;
	char *out = NULL;
	size_t out_len = 0;
	int n, rc;

	memcpy(text, base, used + 1);
	for (i = 0; i < 2; i++) {
		n = snprintf(text + used, sizeof(text) - used,
			     "%s(test_u test_r test_t (%s %s))%s", rule[0],
			     low ? levels[i] : "(s0)",
			     low ? "(s0 (range c0 c3))" : levels[i], rule[1]);
		if (n < 0 || (size_t)n >= sizeof(text) - used)
			abort();
		used += n;
	}

	messages[0] = '\0';
	cil_db_init(&db);
	cil_set_multiple_decls(db, 1);
	if (cil_add_file(db, "context-cats.cil", text, used) != 0)
		abort();
	rc = cil_compile(db);
	*filecons = 0;
	if (rc == 0) {
		if (cil_filecons_to_string(db, &out, &out_len) != 0)
			abort();
		for (i = 0; i < out_len; i++)
			*filecons += out[i] == '\n';
		free(out);
	}
	cil_db_destroy(&db);
	return rc;
}

static int check(const char *const rule[2], const char *level1,
		 const char *level2, int low, int conflict)
{
	/* filecon is the one kind that can be listed without a policydb */
	unsigned int filecons, expected = !strncmp(rule[0], "(filecon", 8);
	int rc = compile(rule, level1, level2, low, &filecons);

	if (conflict && rc != 0)
		return 0;
	if (!conflict && rc == 0 && filecons == expected)
		return 0;
	fprintf(stderr,
		"%s...%swith %s levels %s and %s: expected %s, got %d and %u filecon rule(s)\n%s",
		rule[0], rule[1], low ? "low" : "high", level1, level2,
		conflict ? "a conflict" : "one rule", rc, filecons, messages);
	return 1;
}

int main(void)
{
	unsigned int failed = 0, checked = 0;
	const char *l1, *l2;
	size_t r, p;
	int low;

	cil_set_log_handler(keep_message);
	for (r = 0; r < ARRAY_SIZE(rules); r++) {
		for (low = 0; low <= 1; low++) {
			for (p = 0; p < ARRAY_SIZE(same); p++) {
				l1 = same[p][0];
				l2 = same[p][1];
				failed += check(rules[r], l1, l2, low, 0);
				failed += check(rules[r], l2, l1, low, 0);
				checked += 2;
			}
			for (p = 0; p < ARRAY_SIZE(different); p++) {
				l1 = different[p][0];
				l2 = different[p][1];
				/* Control: each is fine when not contradicted */
				failed += check(rules[r], l1, l1, low, 0);
				failed += check(rules[r], l2, l2, low, 0);
				failed += check(rules[r], l1, l2, low, 1);
				failed += check(rules[r], l2, l1, low, 1);
				checked += 4;
			}
		}
	}
	if (failed) {
		fprintf(stderr, "context categories: %u of %u checks failed\n",
			failed, checked);
		return 1;
	}
	printf("context categories: %u checks passed\n", checked);
	return 0;
}
