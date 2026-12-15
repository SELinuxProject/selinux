/*
 * Category sets that span ebitmap nodes (64 categories each), including
 * sets that skip a node entirely: c63 and c128 are in nodes 0 and 2, and
 * there is no node 1 when nothing in c64..c127 is set. Code that walks
 * every bit of the existing nodes never sees a clear bit between c63 and
 * c128, so it must not treat them as one run.
 */

#include "test-mls-cats.h"
#include "helpers.h"

#include <CUnit/Basic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/policydb/expand.h>
#include <sepol/policydb/mls_types.h>
#include <sepol/policydb/policydb.h>

#include "../src/context.h"
#include "../src/mls.h"
#include "../src/policydb_internal.h"

extern int mls;

static policydb_t cats_policy;
static int cats_policy_loaded;

struct cat_case {
	const unsigned int cats[8];
	unsigned int ncats;
	const char *str; /* how the category set must be written */
};

static const struct cat_case cases[] = {
	{ { 62, 63, 128 }, 3, "c62,c63,c128" },
	{ { 62, 128 }, 2, "c62,c128" },
	{ { 63, 128 }, 2, "c63,c128" },
	{ { 63, 64, 65, 128, 129, 130 }, 6, "c63.c65,c128.c130" },
	{ { 63, 64 }, 2, "c63,c64" },
	{ { 0, 1, 2, 64 }, 4, "c0.c2,c64" },
	{ { 62, 63, 64 }, 3, "c62.c64" },
	{ { 130 }, 1, "c130" },
};

static int set_cats(mls_level_t *l, const struct cat_case *c)
{
	unsigned int i;

	mls_level_init(l);
	l->sens = 1;
	for (i = 0; i < c->ncats; i++) {
		if (ebitmap_set_bit(&l->cat, c->cats[i], 1))
			return -1;
	}
	return 0;
}

int mls_cats_test_init(void)
{
	if (!mls)
		return 0;
	if (test_load_policy(&cats_policy, POLICY_BASE, mls, "test-mls-cats",
			     "cats.conf"))
		return -1;
	cats_policy_loaded = 1;
	return 0;
}

int mls_cats_test_cleanup(void)
{
	if (cats_policy_loaded)
		policydb_destroy(&cats_policy);
	cats_policy_loaded = 0;
	return 0;
}

/* The context string lists exactly the categories that are set. */
static void test_mls_cats_to_string(void)
{
	unsigned int i;

	if (!mls)
		return;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		context_struct_t ctx;
		char *str = NULL, want[256];
		size_t len = 0;

		context_init(&ctx);
		ctx.user = ((user_datum_t *)hashtab_search(
				    cats_policy.p_users.table, "USER1"))
				   ->s.value;
		ctx.role = ((role_datum_t *)hashtab_search(
				    cats_policy.p_roles.table, "ROLE1"))
				   ->s.value;
		ctx.type = ((type_datum_t *)hashtab_search(
				    cats_policy.p_types.table, "TYPE1"))
				   ->s.value;
		ctx.range.level[0].sens = 1;
		if (set_cats(&ctx.range.level[1], &cases[i])) {
			CU_FAIL("out of memory");
			context_destroy(&ctx);
			continue;
		}

		CU_ASSERT_EQUAL(context_to_string(NULL, &cats_policy, &ctx,
						  &str, &len),
				0);
		snprintf(want, sizeof(want), "USER1:ROLE1:TYPE1:s0-s0:%s",
			 cases[i].str);
		CU_ASSERT_PTR_NOT_NULL(str);
		if (str) {
			CU_ASSERT_STRING_EQUAL(str, want);
			/* len counts the terminating NUL. */
			CU_ASSERT_EQUAL(len, strlen(str) + 1);
		}
		free(str);
		context_destroy(&ctx);
	}
}

/*
 * Converting a level to its semantic form and expanding it again gives
 * back exactly the same categories: no category between two separate
 * runs is added.
 */
static void test_mls_cats_semantic_round_trip(void)
{
	unsigned int i;

	if (!mls)
		return;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		mls_level_t level, back;
		mls_semantic_level_t sl;

		mls_level_init(&back);
		mls_semantic_level_init(&sl);
		if (set_cats(&level, &cases[i])) {
			CU_FAIL("out of memory");
			mls_level_destroy(&level);
			continue;
		}

		CU_ASSERT_EQUAL(mls_level_to_semantic(&level, &sl), 0);
		CU_ASSERT_EQUAL(mls_semantic_level_expand(&sl, &back,
							  &cats_policy, NULL),
				0);
		CU_ASSERT_EQUAL(back.sens, level.sens);
		CU_ASSERT(ebitmap_cmp(&back.cat, &level.cat));
		if (!ebitmap_cmp(&back.cat, &level.cat))
			printf("\n  semantic round trip changed %s\n",
			       cases[i].str);

		mls_semantic_level_destroy(&sl);
		mls_level_destroy(&back);
		mls_level_destroy(&level);
	}
}

/* Deterministic pseudo-random sets, so a failure can be reproduced. */
static unsigned int lcg(unsigned int *state)
{
	*state = *state * 1103515245u + 12345u;
	return (*state >> 16) & 0x7fff;
}

/*
 * Fill l->cat with a pseudo-random subset of c0..c130. The sets mix
 * dense runs, sparse picks, clusters around the node boundaries at
 * 63/64 and 127/128, and sets with no category in c64..c127.
 */
static int random_cats(mls_level_t *l, unsigned int *state)
{
	unsigned int c, density = lcg(state) % 5;

	mls_level_init(l);
	l->sens = 1;
	for (c = 0; c <= 130; c++) {
		unsigned int r = lcg(state) % 16;
		int set;

		switch (density) {
		case 0: /* sparse */
			set = (r == 0);
			break;
		case 1: /* dense */
			set = (r < 12);
			break;
		case 2: /* only near the node boundaries */
			set = ((c >= 60 && c <= 67) || c >= 124) && r < 8;
			break;
		case 3: /* nothing in c64..c127, so that node is absent */
			set = (c < 64 || c >= 128) && r < 10;
			break;
		default: /* runs: keep the previous bit's state most of the time */
			set = c > 0 && ebitmap_get_bit(&l->cat, c - 1) ?
				      r < 13 :
				      r < 3;
			break;
		}
		if (set && ebitmap_set_bit(&l->cat, c, 1))
			return -1;
	}
	return 0;
}

/*
 * For many category sets, the written context parses back to exactly
 * the same categories, its length is what mls_compute_context_len()
 * predicted, and the semantic form expands back to the same set.
 */
static void test_mls_cats_random_round_trip(void)
{
	unsigned int n, state = 20261215;

	if (!mls)
		return;

	for (n = 0; n < 2000; n++) {
		context_struct_t ctx, parsed;
		mls_semantic_level_t sl;
		mls_level_t back;
		char *str = NULL;
		size_t len = 0;

		context_init(&ctx);
		context_init(&parsed);
		mls_semantic_level_init(&sl);
		mls_level_init(&back);
		ctx.user = 1;
		ctx.role = 1;
		ctx.type = 1;
		ctx.range.level[0].sens = 1;
		if (random_cats(&ctx.range.level[1], &state)) {
			CU_FAIL("out of memory");
			goto next;
		}

		/* Context string: only the MLS part, after "u:r:t:". */
		if (context_to_string(NULL, &cats_policy, &ctx, &str, &len)) {
			CU_FAIL("context_to_string failed");
			goto next;
		}
		CU_ASSERT_EQUAL(len, strlen(str) + 1);
		{
			const char *mls_part = str;
			int colons = 0;

			while (*mls_part && colons < 3)
				if (*mls_part++ == ':')
					colons++;
			CU_ASSERT_EQUAL(colons, 3);
			CU_ASSERT_EQUAL(mls_from_string(NULL, &cats_policy,
							mls_part, &parsed),
					0);
		}
		CU_ASSERT(ebitmap_cmp(&parsed.range.level[1].cat,
				      &ctx.range.level[1].cat));
		if (!ebitmap_cmp(&parsed.range.level[1].cat,
				 &ctx.range.level[1].cat))
			printf("\n  string round trip changed: %s\n", str);

		/* Semantic form. */
		CU_ASSERT_EQUAL(mls_level_to_semantic(&ctx.range.level[1], &sl),
				0);
		CU_ASSERT_EQUAL(mls_semantic_level_expand(&sl, &back,
							  &cats_policy, NULL),
				0);
		CU_ASSERT(ebitmap_cmp(&back.cat, &ctx.range.level[1].cat));
		if (!ebitmap_cmp(&back.cat, &ctx.range.level[1].cat))
			printf("\n  semantic round trip changed: %s\n", str);
next:
		free(str);
		mls_level_destroy(&back);
		mls_semantic_level_destroy(&sl);
		context_destroy(&parsed);
		context_destroy(&ctx);
	}
}

int mls_cats_add_tests(CU_pSuite suite)
{
	if (CU_add_test(suite, "mls_cats_to_string", test_mls_cats_to_string) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "mls_cats_semantic_round_trip",
			test_mls_cats_semantic_round_trip) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "mls_cats_random_round_trip",
			test_mls_cats_random_round_trip) == NULL)
		return CU_get_error();
	return 0;
}
