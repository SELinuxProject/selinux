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

int mls_cats_add_tests(CU_pSuite suite)
{
	if (CU_add_test(suite, "mls_cats_semantic_round_trip",
			test_mls_cats_semantic_round_trip) == NULL)
		return CU_get_error();
	return 0;
}
