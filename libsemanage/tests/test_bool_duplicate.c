/* SPDX-License-Identifier: LGPL-2.1-or-later */

/*  Regression test: semanage_bool_del_local() has to remove every local
 *  record of a boolean.
 *
 *  booleans.local can hold more than one record of a boolean, e.g. after
 *  booleans.subs_dist made a customized boolean an alias of another
 *  customized one. The last record is the one in effect; if only that one
 *  is removed, an older record takes over.
 */

#include "utilities.h"
#include "test_bool_duplicate.h"

#define BOOLS_LOCAL "test-policy/store/active/booleans.local"

/* booleans.local with one or more records of BOOL_NAME, see test_bool.cil */
#define BOOL_NAME "second_bool"
#define DUP_NONE "first_bool=0\nsecond_bool=1\n"
#define DUP_ALL "second_bool=1\nsecond_bool=0\n"
#define DUP_FIRST "second_bool=1\nsecond_bool=0\nfirst_bool=0\n"
#define DUP_LAST "first_bool=0\nsecond_bool=1\nsecond_bool=0\n"
#define DUP_APART "second_bool=1\nfirst_bool=0\nsecond_bool=0\n"
#define DUP_THREE "second_bool=1\nfirst_bool=0\nsecond_bool=1\nsecond_bool=0\n"

static void test_bool_del_local_duplicate(void);

int boolean_duplicate_test_init(void)
{
	if (create_test_store() < 0) {
		fprintf(stderr, "Could not create test store\n");
		return 1;
	}

	if (write_test_policy_from_file("test_bool.policy") < 0) {
		fprintf(stderr, "Could not write test policy\n");
		return 1;
	}

	return 0;
}

int boolean_duplicate_test_cleanup(void)
{
	if (destroy_test_store() < 0) {
		fprintf(stderr, "Could not destroy test store\n");
		return 1;
	}

	return 0;
}

int boolean_duplicate_add_tests(CU_pSuite suite)
{
	CU_add_test(suite, "bool_del_local_duplicate",
		    test_bool_del_local_duplicate);

	return 0;
}

/* Helpers */

struct match_arg {
	const semanage_bool_key_t *key;
	unsigned int total;
	unsigned int matches;
};

static int handler_bool_match(const semanage_bool_t *record, void *varg)
{
	struct match_arg *arg = varg;

	arg->total++;
	if (semanage_bool_compare(record, arg->key) == 0)
		arg->matches++;

	return 0;
}

/* Check the number of local records, and of those that match the key */
static void check_local_bools(const semanage_bool_key_t *key,
			      unsigned int exp_total, unsigned int exp_matches)
{
	struct match_arg arg = { key, 0, 0 };
	semanage_bool_t **records = NULL;
	unsigned int count = 42;
	unsigned int matches = 0;
	int resp = 42;
	int res;

	CU_ASSERT(semanage_bool_exists_local(sh, key, &resp) >= 0);
	CU_ASSERT(resp == (exp_matches != 0));

	CU_ASSERT(semanage_bool_count_local(sh, &count) >= 0);
	CU_ASSERT(count == exp_total);

	res = semanage_bool_iterate_local(sh, handler_bool_match, &arg);
	CU_ASSERT(res >= 0);
	CU_ASSERT(arg.total == exp_total);
	CU_ASSERT(arg.matches == exp_matches);

	CU_ASSERT_FATAL(semanage_bool_list_local(sh, &records, &count) >= 0);
	CU_ASSERT(count == exp_total);

	for (unsigned int i = 0; i < count; i++) {
		CU_ASSERT_PTR_NOT_NULL_FATAL(records[i]);
		if (semanage_bool_compare(records[i], key) == 0)
			matches++;
		semanage_bool_free(records[i]);
	}

	CU_ASSERT(matches == exp_matches);

	free(records);
}

/* Function bool_del_local: booleans.local has the given content, which is
 * total records, dups of them for BOOL_NAME */
static void helper_bool_del_local_dup(const char *content, unsigned int total,
				      unsigned int dups)
{
	semanage_bool_key_t *key = NULL;
	FILE *fptr;

	/* setup */
	fptr = fopen(BOOLS_LOCAL, "w");
	CU_ASSERT_PTR_NOT_NULL_FATAL(fptr);
	CU_ASSERT(fputs(content, fptr) >= 0);
	CU_ASSERT(fclose(fptr) == 0);

	setup_handle(SH_TRANS);

	CU_ASSERT_FATAL(semanage_bool_key_create(sh, BOOL_NAME, &key) >= 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(key);

	check_local_bools(key, total, dups);

	/* test */
	CU_ASSERT(semanage_bool_del_local(sh, key) >= 0);

	check_local_bools(key, total - dups, 0);

	/* cleanup */
	semanage_bool_key_free(key);
	cleanup_handle(SH_TRANS);
}

static void test_bool_del_local_duplicate(void)
{
	helper_bool_del_local_dup(DUP_NONE, 2, 1);
	helper_bool_del_local_dup(DUP_ALL, 2, 2);
	helper_bool_del_local_dup(DUP_FIRST, 3, 2);
	helper_bool_del_local_dup(DUP_LAST, 3, 2);
	helper_bool_del_local_dup(DUP_APART, 3, 2);
	helper_bool_del_local_dup(DUP_THREE, 4, 3);
}
