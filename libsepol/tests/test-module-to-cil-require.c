#include "test-module-to-cil-require.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/module_to_cil.h>
#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/hashtab.h>
#include <sepol/policydb/link.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REQUIRE_KERNEL_T "(typeattributeset cil_gen_require kernel_t)\n"

extern int mls;

/*
 * Every block of the require-*.conf policies declares one type of its own.
 * The first list has the types of the blocks that are enabled when the
 * policies are linked, the second one those of the blocks that are disabled
 * for want of something that they require.
 */
static const char *const enabled[] = {
	"live_t",
	"base_wants_mod_live_t",
	"first_t",
	"mod_live_t",
	"wants_live_t",
	"inner_wants_live_t",
	"second_t",
	"second_wants_mod_live_t",
	"second_wants_first_t",
};

static const char *const disabled[] = {
	"shelved_t",
	"base_wants_mod_shelved_t",
	"mod_shelved_t",
	"wants_shelved_type_t",
	"wants_shelved_alias_t",
	"wants_shelved_attr_t",
	"wants_shelved_role_t",
	"wants_shelved_user_t",
	"inner_wants_shelved_t",
	"inner_before_user_t",
	"wants_mod_shelved_t",
	"second_wants_mod_shelved_t",
	"second_inner_wants_shelved_t",
};

int module_to_cil_require_test_init(void)
{
	return 0;
}

int module_to_cil_require_test_cleanup(void)
{
	return 0;
}

static void load_and_link(policydb_t *base, policydb_t *mod1, policydb_t *mod2)
{
	policydb_t *mods[] = { mod1, mod2 };

	if (test_load_policy(base, POLICY_BASE, mls, "test-module-to-cil",
			     "require-base.conf"))
		CU_FAIL_FATAL("Failed to load base policy");
	if (test_load_policy(mod1, POLICY_MOD, mls, "test-module-to-cil",
			     "require-module1.conf"))
		CU_FAIL_FATAL("Failed to load first module");
	if (test_load_policy(mod2, POLICY_MOD, mls, "test-module-to-cil",
			     "require-module2.conf"))
		CU_FAIL_FATAL("Failed to load second module");

	CU_ASSERT_FATAL(link_modules(NULL, base, mods, 2, 0) == 0);
}

/* A policy has the types of the enabled blocks and none of the others. */
static void check_types(policydb_t *kernel)
{
	hashtab_t types = kernel->p_types.table;
	const role_datum_t *role;
	const type_datum_t *type;
	unsigned int i;

	for (i = 0; i < sizeof(enabled) / sizeof(enabled[0]); i++)
		CU_ASSERT_PTR_NOT_NULL(hashtab_search(types, enabled[i]));

	for (i = 0; i < sizeof(disabled) / sizeof(disabled[0]); i++)
		CU_ASSERT_PTR_NULL(hashtab_search(types, disabled[i]));

	/* a module block that is enabled gives the role a type of the base */
	role = hashtab_search(kernel->p_roles.table, "sys_r");
	CU_ASSERT_PTR_NOT_NULL_FATAL(role);
	type = hashtab_search(types, "live_t");
	CU_ASSERT_PTR_NOT_NULL_FATAL(type);
	CU_ASSERT(ebitmap_get_bit(&role->types.types, type->s.value - 1));
}

/* Write a policy as CIL, keeping its optional blocks. */
static char *convert(policydb_t *pdb, size_t *len)
{
	char *buf = NULL;
	FILE *out;

	if (pdb->policy_type == POLICY_BASE) {
		/* a base gets a new name, and the old one is not freed */
		free(pdb->name);
		pdb->name = NULL;
	}

	out = open_memstream(&buf, len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(sepol_module_policydb_to_cil(out, pdb, 0) == 0);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	return buf;
}

/* Compiling the CIL of a linked policy must give the same set of blocks. */
static void check_cil(policydb_t *linked)
{
	cil_db_t *db = NULL;
	sepol_policydb_t *kernel = NULL;
	size_t len = 0;
	char *buf = convert(linked, &len);

	cil_db_init(&db);
	cil_set_mls(db, mls);
	CU_ASSERT_FATAL(cil_add_file(db, "linked.cil", buf, len) == SEPOL_OK);
	free(buf);
	CU_ASSERT_FATAL(cil_compile(db) == SEPOL_OK);
	CU_ASSERT_FATAL(cil_build_policydb(db, &kernel) == SEPOL_OK);
	check_types(&kernel->p);

	sepol_policydb_free(kernel);
	cil_db_destroy(&db);
}

/*
 * The reference for the CIL tests below: the blocks that are left when the
 * linked policies are expanded without going through CIL.
 */
static void test_module_to_cil_require_expanded(void)
{
	policydb_t base, mod1, mod2, kernel;

	load_and_link(&base, &mod1, &mod2);

	CU_ASSERT_FATAL(policydb_init(&kernel) == 0);
	CU_ASSERT_FATAL(expand_module(NULL, &base, &kernel, 0, 1) == 0);
	check_types(&kernel);

	policydb_destroy(&kernel);
	policydb_destroy(&base);
	policydb_destroy(&mod1);
	policydb_destroy(&mod2);
}

/*
 * Convert the linked policy after it was written out and read back in. This
 * is what happens to a package that semodule_link made and semodule
 * installs. Where one module declares a symbol, its scope no longer lists
 * the blocks of the other policies that require it. Reading marks every
 * block after the first one as optional.
 */
static void test_module_to_cil_require_linked_image(void)
{
	policydb_t base, mod1, mod2;
	void *image;
	size_t len;
	int rc;

	load_and_link(&base, &mod1, &mod2);

	CU_ASSERT_FATAL(policydb_to_image(NULL, &base, &image, &len) == 0);
	policydb_destroy(&base);
	CU_ASSERT_FATAL(policydb_init(&base) == 0);
	rc = policydb_from_image(NULL, image, len, &base);
	free(image);
	CU_ASSERT_FATAL(rc == 0);

	check_cil(&base);

	policydb_destroy(&base);
	policydb_destroy(&mod1);
	policydb_destroy(&mod2);
}

/*
 * A module that was never linked has no enabled block, and its scopes still
 * are what the compiler wrote. Its optional blocks must come out unchanged:
 * what the global block requires is not repeated inside of them.
 */
static void test_module_to_cil_require_unlinked(void)
{
	policydb_t mod;
	size_t len = 0;
	char *buf;

	if (test_load_policy(&mod, POLICY_MOD, mls, "test-module-to-cil",
			     "require-module2.conf"))
		CU_FAIL_FATAL("Failed to load module");

	buf = convert(&mod, &len);
	CU_ASSERT_PTR_NOT_NULL(strstr(buf, "\n" REQUIRE_KERNEL_T));
	CU_ASSERT_PTR_NULL(strstr(buf, " " REQUIRE_KERNEL_T));

	free(buf);
	policydb_destroy(&mod);
}

int module_to_cil_require_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "module_to_cil_require_expanded",
				test_module_to_cil_require_expanded)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "module_to_cil_require_linked_image",
				test_module_to_cil_require_linked_image)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "module_to_cil_require_unlinked",
				test_module_to_cil_require_unlinked)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
