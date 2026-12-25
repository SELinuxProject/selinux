/* SPDX-License-Identifier: CC0-1.0 */

/*  Regression test: semanage_user_set_prefix() used to accept prefixes
 *  that the users_extra file format cannot represent. Such a prefix was
 *  committed to users_extra.local, which could not be parsed afterwards,
 *  so that every later transaction on the store failed.
 */

#include "utilities.h"
#include "test_user_prefix.h"

static void test_user_set_prefix_valid(void);
static void test_user_set_prefix_invalid(void);

int user_prefix_test_init(void)
{
	if (create_test_store() < 0) {
		fprintf(stderr, "Could not create test store\n");
		return 1;
	}

	if (write_test_policy_from_file("test_user.policy") < 0) {
		fprintf(stderr, "Could not write test policy\n");
		return 1;
	}

	return 0;
}

int user_prefix_test_cleanup(void)
{
	if (destroy_test_store() < 0) {
		fprintf(stderr, "Could not destroy test store\n");
		return 1;
	}

	return 0;
}

int user_prefix_add_tests(CU_pSuite suite)
{
	CU_add_test(suite, "user_set_prefix_valid", test_user_set_prefix_valid);
	CU_add_test(suite, "user_set_prefix_invalid",
		    test_user_set_prefix_invalid);

	return 0;
}

/* Function semanage_user_set_prefix: what users_extra can hold */
static void test_user_set_prefix_valid(void)
{
	const char *const prefixes[] = { "staff", "two words", "tab\tbed " };
	semanage_user_t *user = NULL;
	size_t i;

	/* setup */
	setup_handle(SH_CONNECT);
	CU_ASSERT_FATAL(semanage_user_create(sh, &user) >= 0);

	/* test */
	for (i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
		CU_ASSERT(semanage_user_set_prefix(sh, user, prefixes[i]) == 0);
		CU_ASSERT_STRING_EQUAL(semanage_user_get_prefix(user),
				       prefixes[i]);
	}

	/* cleanup */
	semanage_user_free(user);
	cleanup_handle(SH_CONNECT);
}

/* Function semanage_user_set_prefix: empty or blank, leading whitespace,
 * the terminating semicolon, more than one line
 */
static void test_user_set_prefix_invalid(void)
{
	const char *const prefixes[] = { "", " ", " user", "us;er", "us\ner" };
	semanage_user_t *user = NULL;
	size_t i;

	/* setup */
	setup_handle(SH_CONNECT);
	CU_ASSERT_FATAL(semanage_user_create(sh, &user) >= 0);
	CU_ASSERT(semanage_user_set_prefix(sh, user, "staff") == 0);

	/* test */
	for (i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
		CU_ASSERT(semanage_user_set_prefix(sh, user, prefixes[i]) < 0);
		CU_ASSERT_STRING_EQUAL(semanage_user_get_prefix(user), "staff");
	}

	/* cleanup */
	semanage_user_free(user);
	cleanup_handle(SH_CONNECT);
}
