#include "test-expander-xperms.h"

#include "helpers.h"

#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>

extern int mls;

static policydb_t basemod;
static policydb_t expanded;

int expander_xperms_test_init(void)
{
	if (test_load_policy(&basemod, POLICY_BASE, mls, "test-expander",
			     "xperms-cond-base.conf"))
		return -1;

	if (link_modules(NULL, &basemod, NULL, 0, 0)) {
		fprintf(stderr, "link modules failed\n");
		goto err;
	}

	if (policydb_init(&expanded)) {
		fprintf(stderr, "out of memory\n");
		goto err;
	}

	if (expand_module(NULL, &basemod, &expanded, 0, 0)) {
		fprintf(stderr, "expand modules failed\n");
		policydb_destroy(&expanded);
		goto err;
	}

	return 0;

err:
	policydb_destroy(&basemod);
	return -1;
}

int expander_xperms_test_cleanup(void)
{
	policydb_destroy(&basemod);
	policydb_destroy(&expanded);
	return 0;
}

struct xperm {
	uint8_t specified;
	uint8_t driver;
	uint8_t perm;
};

#define ARRAY_SIZE(a) (sizeof(a) / sizeof(*a))

/*
 * Check that the extended permission rules of a type in one branch of the
 * conditional on a single boolean hold exactly the expected permissions.
 */
static void check_cond_xperms(const char *boolean, int branch, const char *type,
			      const struct xperm *expected, unsigned int len)
{
	const cond_bool_datum_t *booldatum;
	const type_datum_t *typedatum;
	const cond_node_t *cn;
	const cond_av_list_t *cur;
	const avtab_extended_perms_t *xp;
	unsigned int i, bit, found = 0;

	booldatum = hashtab_search(expanded.p_bools.table, boolean);
	CU_ASSERT_PTR_NOT_NULL_FATAL(booldatum);
	typedatum = hashtab_search(expanded.p_types.table, type);
	CU_ASSERT_PTR_NOT_NULL_FATAL(typedatum);

	for (cn = expanded.cond_list; cn; cn = cn->next) {
		if (cn->expr && !cn->expr->next &&
		    cn->expr->expr_type == COND_BOOL &&
		    cn->expr->boolean == booldatum->s.value)
			break;
	}
	CU_ASSERT_PTR_NOT_NULL_FATAL(cn);

	cur = branch ? cn->true_list : cn->false_list;
	for (; cur; cur = cur->next) {
		if (cur->node->key.source_type != typedatum->s.value)
			continue;

		CU_ASSERT(cur->node->key.specified & AVTAB_XPERMS_ALLOWED);
		xp = cur->node->datum.xperms;
		CU_ASSERT_PTR_NOT_NULL_FATAL(xp);

		for (bit = 0; bit < sizeof(xp->perms) * 8; bit++) {
			if (!xperm_test(bit, xp->perms))
				continue;

			for (i = 0; i < len; i++) {
				if (expected[i].specified == xp->specified &&
				    expected[i].driver == xp->driver &&
				    expected[i].perm == bit)
					break;
			}
			CU_ASSERT(i < len);
			found++;
		}
	}
	CU_ASSERT_EQUAL(found, len);
}

/*
 * A rule must not be merged into the node of another driver of the same
 * conditional when a different conditional has a node for its driver.
 */
static void test_expander_xperms_cond_other_cond(void)
{
	static const struct xperm a_true[] = {
		{ AVTAB_XPERMS_IOCTLFUNCTION, 0x54, 0x14 },
		{ AVTAB_XPERMS_IOCTLFUNCTION, 0x89, 0x10 },
	};
	static const struct xperm b_true[] = {
		{ AVTAB_XPERMS_IOCTLFUNCTION, 0x89, 0x12 },
	};

	check_cond_xperms("xperm_a_b", 1, "xperm_test1_t", a_true,
			  ARRAY_SIZE(a_true));
	check_cond_xperms("xperm_a_b", 0, "xperm_test1_t", NULL, 0);
	check_cond_xperms("xperm_b_b", 1, "xperm_test1_t", b_true,
			  ARRAY_SIZE(b_true));
	check_cond_xperms("xperm_b_b", 0, "xperm_test1_t", NULL, 0);
}

/*
 * A rule must not be merged into the node of another driver of the same
 * branch when the other branch has a node for its driver.
 */
static void test_expander_xperms_cond_other_branch(void)
{
	static const struct xperm a_true[] = {
		{ AVTAB_XPERMS_IOCTLFUNCTION, 0x54, 0x14 },
		{ AVTAB_XPERMS_IOCTLFUNCTION, 0x89, 0x10 },
	};
	static const struct xperm a_false[] = {
		{ AVTAB_XPERMS_IOCTLFUNCTION, 0x89, 0x12 },
	};

	check_cond_xperms("xperm_a_b", 1, "xperm_test2_t", a_true,
			  ARRAY_SIZE(a_true));
	check_cond_xperms("xperm_a_b", 0, "xperm_test2_t", a_false,
			  ARRAY_SIZE(a_false));
}

/*
 * A rule for single ioctls must not be merged into a whole-driver node of
 * the same conditional when a different conditional has a node for its driver.
 */
static void test_expander_xperms_cond_whole_driver(void)
{
	static const struct xperm a_true[] = {
		{ AVTAB_XPERMS_IOCTLDRIVER, 0x00, 0x45 },
		{ AVTAB_XPERMS_IOCTLFUNCTION, 0x89, 0x10 },
	};
	static const struct xperm b_true[] = {
		{ AVTAB_XPERMS_IOCTLFUNCTION, 0x89, 0x12 },
	};

	check_cond_xperms("xperm_a_b", 1, "xperm_test3_t", a_true,
			  ARRAY_SIZE(a_true));
	check_cond_xperms("xperm_a_b", 0, "xperm_test3_t", NULL, 0);
	check_cond_xperms("xperm_b_b", 1, "xperm_test3_t", b_true,
			  ARRAY_SIZE(b_true));
	check_cond_xperms("xperm_b_b", 0, "xperm_test3_t", NULL, 0);
}

int expander_xperms_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "expander_xperms_cond_other_cond",
				test_expander_xperms_cond_other_cond)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "expander_xperms_cond_other_branch",
				test_expander_xperms_cond_other_branch)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "expander_xperms_cond_whole_driver",
				test_expander_xperms_cond_whole_driver)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
