#include "test-link-packages.h"

#include "helpers.h"

#include <sepol/module.h>
#include <sepol/policydb/module.h>

#include <stdlib.h>
#include <string.h>

extern int mls;

int link_packages_test_init(void)
{
	return 0;
}

int link_packages_test_cleanup(void)
{
	return 0;
}

/* Build a package whose file and netfilter contexts are both text. */
static sepol_module_package_t *
create_package(int policy_type, const char *policy_name, const char *text)
{
	sepol_module_package_t *pkg = NULL;
	char *data;
	int rc;

	rc = sepol_module_package_create(&pkg);
	CU_ASSERT_FATAL(rc == 0);

	policydb_destroy(&pkg->policy->p);
	rc = test_load_policy(&pkg->policy->p, policy_type, mls, "test-linker",
			      policy_name);
	CU_ASSERT_FATAL(rc == 0);

	data = strdup(text);
	CU_ASSERT_PTR_NOT_NULL_FATAL(data);
	rc = sepol_module_package_set_file_contexts(pkg, data, strlen(data));
	CU_ASSERT_FATAL(rc == 0);
	rc = sepol_module_package_set_netfilter_contexts(pkg, data,
							 strlen(data));
	CU_ASSERT_FATAL(rc == 0);
	free(data);

	return pkg;
}

static void test_link(const char *base_text, const char *mod1_text,
		      const char *mod2_text, const char *expected)
{
	sepol_module_package_t *base, *mods[2];
	size_t len = strlen(expected);

	base = create_package(POLICY_BASE, "small-base.conf", base_text);
	mods[0] = create_package(POLICY_MOD, "module1.conf", mod1_text);
	mods[1] = create_package(POLICY_MOD, "module2.conf", mod2_text);

	CU_ASSERT_FATAL(sepol_link_packages(NULL, base, mods, 2, 0) == 0);

	CU_ASSERT(base->file_contexts_len == len &&
		  !memcmp(base->file_contexts, expected, len));
	CU_ASSERT(base->netfilter_contexts_len == len &&
		  !memcmp(base->netfilter_contexts, expected, len));

	sepol_module_package_free(base);
	sepol_module_package_free(mods[0]);
	sepol_module_package_free(mods[1]);
}

/* An unterminated last line must not run into the next package's first. */
static void test_link_packages_missing_newline(void)
{
	test_link("b", "m1\n", "m2\n", "b\nm1\nm2\n");
	test_link("b\n", "m1", "m2\n", "b\nm1\nm2\n");
	test_link("b", "m1", "m2", "b\nm1\nm2");
	test_link("b", "", "m2\n", "b\nm2\n");
	test_link("", "m1", "m2\n", "m1\nm2\n");
}

/* Text that already links line by line comes out byte for byte the same. */
static void test_link_packages_unchanged(void)
{
	test_link("b\n", "m1\n", "m2\n", "b\nm1\nm2\n");
	test_link("b\n", "m1\n", "m2", "b\nm1\nm2");
	test_link("b\n", "m1", "", "b\nm1");
	test_link("b", "", "", "b");
	test_link("", "", "m2", "m2");
	test_link("", "", "", "");
}

int link_packages_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "link_packages_missing_newline",
				test_link_packages_missing_newline)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "link_packages_unchanged",
				test_link_packages_unchanged)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
