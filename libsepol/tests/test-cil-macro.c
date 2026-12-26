#define _GNU_SOURCE

#include "test-cil-macro.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>
#include <sepol/policydb/policydb.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

/* The statements that every policy needs */
static const char base_policy[] =
	"(class file (read write))"
	"(classorder (file))"
	"(sid kernel)"
	"(sidorder (kernel))"
	"(sidcontext kernel (u r kernel_t ((s0) (s0))))"
	"(sensitivity s0)"
	"(sensitivityorder (s0))"
	"(category c0)"
	"(categoryorder (c0))"
	"(sensitivitycategory s0 (c0))"
	"(user u)"
	"(userrole u r)"
	"(userlevel u (s0))"
	"(userrange u ((s0) (s0)))"
	"(role r)"
	"(type kernel_t)"
	"(roletype r kernel_t)";

int cil_macro_test_init(void)
{
	return 0;
}

int cil_macro_test_cleanup(void)
{
	return 0;
}

/* Compile the base policy and the given CIL statements into a policydb */
static sepol_policydb_t *test_compile_cil(const char *policy)
{
	sepol_policydb_t *pdb = NULL;
	cil_db_t *db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base_policy, strlen(base_policy));
	if (rc == SEPOL_OK) {
		rc = cil_add_file(db, "test.cil", policy, strlen(policy));
	}
	if (rc == SEPOL_OK) {
		rc = cil_compile(db);
	}
	if (rc == SEPOL_OK) {
		rc = cil_build_policydb(db, &pdb);
	}
	cil_db_destroy(&db);

	return rc == SEPOL_OK ? pdb : NULL;
}

/* Is there an allow rule for the class file with these two types? */
static int test_file_allowed(policydb_t *p, const char *source,
			     const char *target)
{
	type_datum_t *stype = hashtab_search(p->p_types.table, source);
	type_datum_t *ttype = hashtab_search(p->p_types.table, target);
	class_datum_t *tclass = hashtab_search(p->p_classes.table, "file");
	avtab_key_t key;

	CU_ASSERT_PTR_NOT_NULL_FATAL(stype);
	CU_ASSERT_PTR_NOT_NULL_FATAL(ttype);
	CU_ASSERT_PTR_NOT_NULL_FATAL(tclass);

	key.source_type = stype->s.value;
	key.target_type = ttype->s.value;
	key.target_class = tclass->s.value;
	key.specified = AVTAB_ALLOWED;

	return avtab_search(&p->te_avtab, &key) != NULL;
}

/*
 * A name that a macro declares is declared in the namespace of the outermost
 * call when the macro is called from another macro. The rules of the macro
 * must use that declaration, and neither an argument of the calling macro nor
 * a declaration in the namespace where the calling macro is defined.
 *
 * The macro private_keys is called from a macro in a block that declares the
 * name (web), from a macro that has a parameter of that name (mail) and
 * through more than one macro, with an optional in between (db).
 */
static void test_cil_macro_nested_decl(void)
{
	const char *policy = "(macro private_keys ((type domain))"
			     "  (type keys)"
			     "  (allow domain keys (file (read write))))"
			     "(block authority"
			     "  (type keys)"
			     "  (macro client ((type domain))"
			     "    (call private_keys (domain))))"
			     "(block web"
			     "  (type process)"
			     "  (call authority.client (process)))"
			     "(macro keys_for ((type domain) (type keys))"
			     "  (call private_keys (domain)))"
			     "(block mail"
			     "  (type process)"
			     "  (type spool)"
			     "  (call keys_for (process spool)))"
			     "(block registry"
			     "  (type keys)"
			     "  (macro client ((type domain))"
			     "    (optional nested"
			     "      (call authority.client (domain)))))"
			     "(block db"
			     "  (type process)"
			     "  (call registry.client (process)))";
	sepol_policydb_t *pdb;
	policydb_t *p;

	pdb = test_compile_cil(policy);
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	p = &pdb->p;

	CU_ASSERT_TRUE(test_file_allowed(p, "web.process", "web.keys"));
	CU_ASSERT_FALSE(test_file_allowed(p, "web.process", "authority.keys"));

	CU_ASSERT_TRUE(test_file_allowed(p, "mail.process", "mail.keys"));
	CU_ASSERT_FALSE(test_file_allowed(p, "mail.process", "mail.spool"));

	CU_ASSERT_TRUE(test_file_allowed(p, "db.process", "db.keys"));
	CU_ASSERT_FALSE(test_file_allowed(p, "db.process", "authority.keys"));
	CU_ASSERT_FALSE(test_file_allowed(p, "db.process", "registry.keys"));

	sepol_policydb_free(pdb);
}

/* Compile a macro with the parameter (type x) and these statements, and
 * a call of it with kernel_t */
static sepol_policydb_t *test_compile_macro(const char *body)
{
	sepol_policydb_t *pdb;
	char *policy;

	if (asprintf(&policy,
		     "(tunable on true)"
		     "(tunable off false)"
		     "(type secret)"
		     "(macro m ((type x))\n%s\n"
		     "  (allow x secret (file (read))))"
		     "(call m (kernel_t))",
		     body) < 0)
		return NULL;

	pdb = test_compile_cil(policy);
	free(policy);

	return pdb;
}

/*
 * A declaration in a macro cannot have the name of a parameter of the
 * same kind: the rules of the macro would be for what is declared, not
 * for what the macro is called with. That holds for a declaration that
 * is put into the namespace of the macro from an optional or from
 * between line marks as well.
 */
static void test_cil_macro_shadowed_parameter(void)
{
	static const char *const refused[] = {
		"(type x)",
		"(optional o (type x))",
		"(optional o (optional p (type x)))",
		";;* lms 1 x.te\n(type x)\n;;* lme",
		";;* lmx 1 x.te\n(type x)\n;;* lme",
		";;* lms 1 x.te\n(optional o\n;;* lms 2 y.te\n(type x)\n;;* lme\n)\n;;* lme",
		"(tunableif on (true (type x)))",
		"(tunableif on (true (optional o (type x))))",
		"(tunableif off (true (allow x self (file (write)))) (false (type x)))",
	};
	static const char *const accepted[] = {
		"(optional o (type y))",
		/* another kind of name */
		"(optional o (role x))",
		/* the branch that is not taken declares nothing */
		"(tunableif off (true (optional o (type x))))",
	};
	sepol_policydb_t *pdb;
	size_t i;

	for (i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
		pdb = test_compile_macro(refused[i]);
		CU_ASSERT_PTR_NULL(pdb);
		if (pdb != NULL) {
			fprintf(stderr, "accepted: %s\n", refused[i]);
			sepol_policydb_free(pdb);
		}
	}

	for (i = 0; i < sizeof(accepted) / sizeof(accepted[0]); i++) {
		pdb = test_compile_macro(accepted[i]);
		CU_ASSERT_PTR_NOT_NULL(pdb);
		if (pdb == NULL) {
			fprintf(stderr, "refused: %s\n", accepted[i]);
			continue;
		}
		CU_ASSERT_TRUE(
			test_file_allowed(&pdb->p, "kernel_t", "secret"));
		sepol_policydb_free(pdb);
	}
}

int cil_macro_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_macro_shadowed_parameter",
				test_cil_macro_shadowed_parameter)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_macro_nested_decl",
				test_cil_macro_nested_decl)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
