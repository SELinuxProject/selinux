#include "test-module-to-cil-roles.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/module_to_cil.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>

#include <stdio.h>
#include <stdlib.h>

extern int mls;

static int role_has_type(const policydb_t *p, const char *role,
			 const char *type)
{
	const role_datum_t *r = hashtab_search(p->p_roles.table, role);
	const type_datum_t *t = hashtab_search(p->p_types.table, type);

	if (r == NULL || t == NULL)
		return 0;

	return ebitmap_get_bit(&r->types.types, t->s.value - 1);
}

/*
 * A role types statement inside an optional block may name types that come
 * from the blocks around it. Converting a linked base to CIL and building
 * that CIL must leave each role with the types the expanded base gives it:
 * the enabled ones among those named in an enabled block.
 */
void test_module_to_cil_linked_role_types(void)
{
	static const struct {
		const char *role;
		const char *type;
		int allowed;
	} checks[] = {
		{ "sys_role", "sys_isid", 1 },
		{ "test_r", "declared_t", 1 },
		{ "test_r", "required_t", 1 },
		{ "test_r", "typeattr_t", 1 },
		{ "member_r", "roleattr_t", 1 },
		{ "test_r", "deep_t", 1 },
		{ "test_r", "else_t", 1 },
		{ "test_r", "before_user_t", 1 },
		{ "test_r", "sys_isid", 0 },
		{ "test_r", "roleattr_t", 0 },
		{ "member_r", "sys_isid", 0 },
		{ "member_r", "required_t", 0 },
		{ "sys_role", "required_t", 0 },
		{ "sys_role", "disabled_t", 0 },
		{ "member_r", "disabled_t", 0 },
	};
	policydb_t basemod, expanded;
	sepol_policydb_t *cil_pdb = NULL;
	cil_db_t *db = NULL;
	char *buf = NULL;
	size_t len = 0;
	unsigned int i;
	FILE *out;

	if (test_load_policy(&basemod, POLICY_BASE, mls, "test-module-to-cil",
			     "role-optional.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &basemod, &expanded, 0, 1))
		CU_FAIL_FATAL("Failed to expand policy");

	/* A base gets a new name on conversion; the old one is not freed. */
	free(basemod.name);
	basemod.name = NULL;

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(sepol_module_policydb_to_cil(out, &basemod, 1) == 0);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	cil_db_init(&db);
	cil_set_mls(db, mls);
	CU_ASSERT_FATAL(cil_add_file(db, "base.cil", buf, len) == SEPOL_OK);
	CU_ASSERT_FATAL(cil_compile(db) == SEPOL_OK);
	CU_ASSERT_FATAL(cil_build_policydb(db, &cil_pdb) == SEPOL_OK);

	for (i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
		const char *role = checks[i].role;
		const char *type = checks[i].type;
		int allowed = checks[i].allowed;

		CU_ASSERT(role_has_type(&expanded, role, type) == allowed);
		CU_ASSERT(role_has_type(&cil_pdb->p, role, type) == allowed);
	}

	sepol_policydb_free(cil_pdb);
	cil_db_destroy(&db);
	free(buf);
	policydb_destroy(&basemod);
	policydb_destroy(&expanded);
}
