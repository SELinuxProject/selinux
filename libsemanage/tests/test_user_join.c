/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Regression test for the join of the two halves of a user record
 * (database_join.c) when one of them lists a user more than once.
 */

#include "utilities.h"
#include "test_user_join.h"

/* The users of test_user_join.cil */
#define USER_COUNT 3

/* users_extra as it is written for a policy with two userprefix
 * statements for first_u, the first line counts */
#define USERS_EXTRA                    \
	"user first_u prefix staff;\n" \
	"user second_u prefix user;\n" \
	"user first_u prefix user;\n"

/* A local user that users.local lists twice, the first line counts */
#define USERS_LOCAL                                                 \
	"user first_u roles { first_r } level s0:c0 range s0:c0;\n" \
	"user first_u roles { first_r } level s0 range s0;\n"
#define USERS_EXTRA_LOCAL "user first_u prefix staff;\n"

/* users_policy.h */
static void test_user_join_repeated_extra(void);

/* users_local.h */
static void test_user_join_repeated_base_local(void);

static int write_store_file(const char *path, const char *data)
{
	FILE *fptr = fopen(path, "w");

	if (!fptr) {
		perror("fopen");
		return -1;
	}

	if (fputs(data, fptr) < 0) {
		perror("fputs");
		fclose(fptr);
		return -1;
	}

	if (fclose(fptr) != 0) {
		perror("fclose");
		return -1;
	}

	return 0;
}

int user_join_test_init(void)
{
	if (create_test_store() < 0) {
		fprintf(stderr, "Could not create test store\n");
		return 1;
	}

	if (write_test_policy_from_file("test_user_join.policy") < 0) {
		fprintf(stderr, "Could not write test policy\n");
		return 1;
	}

	if (write_store_file("test-policy/store/active/users_extra",
			     USERS_EXTRA) < 0 ||
	    write_store_file("test-policy/store/active/users.local",
			     USERS_LOCAL) < 0 ||
	    write_store_file("test-policy/store/active/users_extra.local",
			     USERS_EXTRA_LOCAL) < 0) {
		fprintf(stderr, "Could not write test users\n");
		return 1;
	}

	return 0;
}

int user_join_test_cleanup(void)
{
	if (destroy_test_store() < 0) {
		fprintf(stderr, "Could not destroy test store\n");
		return 1;
	}

	return 0;
}

int user_join_add_tests(CU_pSuite suite)
{
	CU_add_test(suite, "user_join_repeated_extra",
		    test_user_join_repeated_extra);
	CU_add_test(suite, "user_join_repeated_base_local",
		    test_user_join_repeated_base_local);

	return 0;
}

/* Helpers */

static void check_first_user(const semanage_user_t *user)
{
	const char *prefix = semanage_user_get_prefix(user);
	const char *mlslevel = semanage_user_get_mlslevel(user);
	const char *mlsrange = semanage_user_get_mlsrange(user);

	/* the roles, level and range of the user are there */
	CU_ASSERT(semanage_user_get_num_roles(user) == 1);
	CU_ASSERT(semanage_user_has_role(user, "first_r"));
	CU_ASSERT_PTR_NOT_NULL(mlslevel);
	if (mlslevel)
		CU_ASSERT_STRING_EQUAL(mlslevel, "s0:c0");
	CU_ASSERT_PTR_NOT_NULL(mlsrange);
	if (mlsrange)
		CU_ASSERT_STRING_EQUAL(mlsrange, "s0:c0");

	/* and so is the first prefix listed for the user */
	CU_ASSERT_PTR_NOT_NULL(prefix);
	if (prefix)
		CU_ASSERT_STRING_EQUAL(prefix, "staff");
}

/* Function semanage_user_count, semanage_user_list, semanage_user_query
 * with a user that users_extra lists twice
 */
static void test_user_join_repeated_extra(void)
{
	semanage_user_t **records = NULL;
	semanage_user_t *user = NULL;
	semanage_user_key_t *key = NULL;
	unsigned int count = 42;
	unsigned int first = 0;

	/* setup */
	setup_handle(SH_CONNECT);
	CU_ASSERT(semanage_user_key_create(sh, "first_u", &key) >= 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(key);

	/* test */
	CU_ASSERT(semanage_user_count(sh, &count) >= 0);
	CU_ASSERT(count == USER_COUNT);

	CU_ASSERT_FATAL(semanage_user_list(sh, &records, &count) >= 0);
	CU_ASSERT(count == USER_COUNT);

	for (unsigned int i = 0; i < count; i++) {
		if (semanage_user_compare(records[i], key) == 0) {
			check_first_user(records[i]);
			first++;
		}
		semanage_user_free(records[i]);
	}
	free(records);

	CU_ASSERT(first == 1);

	CU_ASSERT(semanage_user_query(sh, key, &user) >= 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(user);
	check_first_user(user);

	/* cleanup */
	semanage_user_free(user);
	semanage_user_key_free(key);
	cleanup_handle(SH_CONNECT);
}

/* Function semanage_user_count_local, semanage_user_query_local
 * with a user that users.local lists twice
 */
static void test_user_join_repeated_base_local(void)
{
	semanage_user_t *user = NULL;
	semanage_user_key_t *key = NULL;
	unsigned int count = 42;

	/* setup */
	setup_handle(SH_CONNECT);
	CU_ASSERT(semanage_user_key_create(sh, "first_u", &key) >= 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(key);

	/* test */
	CU_ASSERT(semanage_user_count_local(sh, &count) >= 0);
	CU_ASSERT(count == 1);

	CU_ASSERT(semanage_user_query_local(sh, key, &user) >= 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(user);
	check_first_user(user);

	/* cleanup */
	semanage_user_free(user);
	semanage_user_key_free(key);
	cleanup_handle(SH_CONNECT);
}
