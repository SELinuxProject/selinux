#include "test-users.h"

#include "helpers.h"

#include <sepol/context.h>
#include <sepol/context_record.h>
#include <sepol/policydb.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/hierarchy.h>
#include <sepol/policydb/link.h>
#include <sepol/user_record.h>
#include <sepol/users.h>

extern int mls;

int users_test_init(void)
{
	return 0;
}

int users_test_cleanup(void)
{
	return 0;
}

static void load_kernel_policy(sepol_policydb_t **kernel)
{
	policydb_t basemod;

	if (test_load_policy(&basemod, POLICY_BASE, mls, "test-users",
			     "user-modify.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (sepol_policydb_create(kernel))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &basemod, &(*kernel)->p, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	policydb_destroy(&basemod);
}

static int check_context(sepol_policydb_t *kernel, const char *str)
{
	sepol_context_t *con;
	int rc;

	if (sepol_context_from_string(NULL, str, &con))
		CU_FAIL_FATAL("Failed to create context");

	rc = sepol_context_check(NULL, kernel, con);
	sepol_context_free(con);
	return rc;
}

/*
 * Storing the unchanged record of an existing user must not alter the user:
 * the record has no bounds to restore them from, and the expanded role set
 * contexts are validated against has to be rebuilt along with the roles.
 */
static void test_users_modify_existing(void)
{
	const char *con = mls ? "child_u:staff_r:staff_t:s0" :
				"child_u:staff_r:staff_t";
	sepol_policydb_t *kernel;
	sepol_user_key_t *key;
	sepol_user_t *user;
	user_datum_t *parent, *child;

	load_kernel_policy(&kernel);

	parent = hashtab_search(kernel->p.p_users.table, "parent_u");
	child = hashtab_search(kernel->p.p_users.table, "child_u");
	CU_ASSERT_PTR_NOT_NULL_FATAL(parent);
	CU_ASSERT_PTR_NOT_NULL_FATAL(child);
	child->bounds = parent->s.value;

	CU_ASSERT_EQUAL(check_context(kernel, con), 0);

	CU_ASSERT_FATAL(sepol_user_key_create(NULL, "child_u", &key) == 0);
	CU_ASSERT_FATAL(sepol_user_query(NULL, kernel, key, &user) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(user);
	CU_ASSERT_EQUAL(sepol_user_modify(NULL, kernel, key, user), 0);

	CU_ASSERT_PTR_EQUAL(hashtab_search(kernel->p.p_users.table, "child_u"),
			    child);
	CU_ASSERT_EQUAL(child->bounds, parent->s.value);
	CU_ASSERT(ebitmap_cmp(&child->cache, &child->roles.roles));
	CU_ASSERT_EQUAL(check_context(kernel, con), 0);

	sepol_user_free(user);
	sepol_user_key_free(key);
	sepol_policydb_free(kernel);
}

/* Store the record of an existing user with these roles */
static int modify_roles(sepol_policydb_t *kernel, const char *name,
			const char *const *roles)
{
	sepol_user_key_t *key;
	sepol_user_t *user;
	int rc;

	CU_ASSERT_FATAL(sepol_user_key_create(NULL, name, &key) == 0);
	CU_ASSERT_FATAL(sepol_user_query(NULL, kernel, key, &user) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(user);
	sepol_user_del_role(user, "staff_r");
	sepol_user_del_role(user, "extra_r");
	for (; *roles; roles++)
		CU_ASSERT_FATAL(sepol_user_add_role(NULL, user, *roles) == 0);
	rc = sepol_user_modify(NULL, kernel, key, user);
	sepol_user_free(user);
	sepol_user_key_free(key);

	return rc;
}

/*
 * The bounds of a user are kept, so its new roles must stay within those of
 * the user that bounds it, and the roles of the users that it bounds within
 * its new roles: the kernel does not load a policy in which they do not.
 */
static void test_users_modify_bounds(void)
{
	static const char *const staff[] = { "staff_r", NULL };
	static const char *const extra[] = { "extra_r", NULL };
	static const char *const both[] = { "staff_r", "extra_r", NULL };
	static const char *const sys[] = { "staff_r", "sys_role", NULL };
	static const struct {
		const char *name;
		const char *const *roles;
		int rc;
	} cases[] = {
		/* parent_u has staff_r and extra_r, child_u staff_r */
		{ "child_u", both, 0 }, { "child_u", extra, 0 },
		{ "child_u", sys, -1 }, { "parent_u", staff, 0 },
		{ "parent_u", sys, 0 }, { "parent_u", extra, -1 },
	};
	sepol_policydb_t *kernel;
	user_datum_t *parent, *child;
	size_t i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		load_kernel_policy(&kernel);
		parent = hashtab_search(kernel->p.p_users.table, "parent_u");
		child = hashtab_search(kernel->p.p_users.table, "child_u");
		CU_ASSERT_PTR_NOT_NULL_FATAL(parent);
		CU_ASSERT_PTR_NOT_NULL_FATAL(child);
		child->bounds = parent->s.value;
		CU_ASSERT_EQUAL(bounds_check_users(NULL, &kernel->p), 0);

		CU_ASSERT_EQUAL(modify_roles(kernel, cases[i].name,
					     cases[i].roles),
				cases[i].rc);
		CU_ASSERT_EQUAL(child->bounds, parent->s.value);
		CU_ASSERT_EQUAL(parent->bounds, 0);
		/* What is accepted is a policy that the kernel loads */
		if (cases[i].rc == 0)
			CU_ASSERT_EQUAL(bounds_check_users(NULL, &kernel->p),
					0);

		sepol_policydb_free(kernel);
	}

	/* Without bounds a user can get any role */
	load_kernel_policy(&kernel);
	CU_ASSERT_EQUAL(modify_roles(kernel, "child_u", sys), 0);
	CU_ASSERT_EQUAL(modify_roles(kernel, "parent_u", extra), 0);
	sepol_policydb_free(kernel);
}

/* A user added with sepol_user_modify() gets its expanded role set as well. */
static void test_users_modify_new(void)
{
	const char *con = mls ? "new_u:staff_r:staff_t:s0" :
				"new_u:staff_r:staff_t";
	sepol_policydb_t *kernel;
	sepol_user_key_t *key;
	sepol_user_t *user;
	user_datum_t *datum;

	load_kernel_policy(&kernel);

	CU_ASSERT_FATAL(sepol_user_create(NULL, &user) == 0);
	CU_ASSERT_FATAL(sepol_user_set_name(NULL, user, "new_u") == 0);
	CU_ASSERT_FATAL(sepol_user_add_role(NULL, user, "staff_r") == 0);
	if (mls) {
		CU_ASSERT_FATAL(sepol_user_set_mlslevel(NULL, user, "s0") == 0);
		CU_ASSERT_FATAL(sepol_user_set_mlsrange(NULL, user, "s0") == 0);
	}
	CU_ASSERT_FATAL(sepol_user_key_extract(NULL, user, &key) == 0);
	CU_ASSERT_EQUAL(sepol_user_modify(NULL, kernel, key, user), 0);

	datum = hashtab_search(kernel->p.p_users.table, "new_u");
	CU_ASSERT_PTR_NOT_NULL_FATAL(datum);
	CU_ASSERT_EQUAL(datum->bounds, 0);
	CU_ASSERT(ebitmap_cmp(&datum->cache, &datum->roles.roles));
	CU_ASSERT_EQUAL(check_context(kernel, con), 0);

	sepol_user_free(user);
	sepol_user_key_free(key);
	sepol_policydb_free(kernel);
}

int users_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "users_modify_existing",
				test_users_modify_existing)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "users_modify_bounds",
				test_users_modify_bounds)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL ==
	    CU_add_test(suite, "users_modify_new", test_users_modify_new)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
