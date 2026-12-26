#define _GNU_SOURCE

#include "test-cil-call-args.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb/policydb.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * The names in an anonymous argument of a call are written by the caller. They
 * mean what they mean in a statement at the place of the call, and what they
 * mean in a named argument: declarations in the namespace of the macro, the
 * parameters of the macro and the way the macro uses the parameter do not
 * change that.
 *
 * Each policy gives class permissions and levels to a "direct" type or user
 * with statements in the namespace of the call, and the same ones to an
 * "anonymous" type or user with anonymous arguments of a call.
 */

static const char base_cil[] =
	"(mls true)\n"
	"(class file (read write execute))\n"
	"(class dir (read write execute))\n"
	"(classorder (file dir))\n"
	"(sensitivity s0)\n"
	"(sensitivity s1)\n"
	"(sensitivityorder (s0 s1))\n"
	"(category c0)\n"
	"(category c1)\n"
	"(categoryorder (c0 c1))\n"
	"(sensitivitycategory s0 (c0 c1))\n"
	"(sensitivitycategory s1 (c0 c1))\n"
	"(role r)\n"
	"(user u)\n"
	"(userrole u r)\n"
	"(userlevel u (s0))\n"
	"(userrange u ((s0) (s0)))\n"
	"(type kernel_t)\n"
	"(roletype r kernel_t)\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(sidcontext kernel (u r kernel_t ((s0) (s0))))\n"
	"(type data_t)\n"
	"(roletype r data_t)\n";

/* lib and app declare the same names with different meanings */
static const char namespace_cil[] =
	"(block lib\n"
	"  (classmap ops (use))\n"
	"  (classmapping ops use (file (read write execute)))\n"
	"  (categoryset cats (c1))\n"
	"  (level low (s0))\n"
	"  (level high (s1 (c0 c1)))\n"
	"  (macro grant ((type T) (classpermission P))\n"
	"    (allow T data_t P))\n"
	"  (macro label ((user U) (level L) (levelrange R))\n"
	"    (userlevel U L)\n"
	"    (userrange U R))\n"
	"  (macro clear ((user U) (categoryset C))\n"
	"    (userlevel U (s0))\n"
	"    (userrange U ((s0) (s1 (C)))))\n"
	"  (type direct_t)\n"
	"  (roletype r direct_t)\n"
	"  (allow direct_t data_t (ops (use)))\n"
	"  (user label_direct_u)\n"
	"  (userrole label_direct_u r)\n"
	"  (userlevel label_direct_u (s0 (cats)))\n"
	"  (userrange label_direct_u (low high))\n"
	"  (user clear_direct_u)\n"
	"  (userrole clear_direct_u r)\n"
	"  (userlevel clear_direct_u (s0))\n"
	"  (userrange clear_direct_u ((s0) (s1 (cats)))))\n"
	"(block app\n"
	"  (classmap ops (use))\n"
	"  (classmapping ops use (file (read)))\n"
	"  (categoryset cats (c0))\n"
	"  (level low (s0))\n"
	"  (level high (s0 (c0)))\n"
	"  (type direct_t)\n"
	"  (roletype r direct_t)\n"
	"  (allow direct_t data_t (ops (use)))\n"
	"  (type named_t)\n"
	"  (roletype r named_t)\n"
	"  (classpermission perms)\n"
	"  (classpermissionset perms (ops (use)))\n"
	"  (call lib.grant (named_t perms))\n"
	"  (type anonymous_t)\n"
	"  (roletype r anonymous_t)\n"
	"  (call lib.grant (anonymous_t (ops (use))))\n"
	"  (user label_direct_u)\n"
	"  (userrole label_direct_u r)\n"
	"  (userlevel label_direct_u (s0 (cats)))\n"
	"  (userrange label_direct_u (low high))\n"
	"  (user label_named_u)\n"
	"  (userrole label_named_u r)\n"
	"  (level level (s0 (cats)))\n"
	"  (levelrange range (low high))\n"
	"  (call lib.label (label_named_u level range))\n"
	"  (user label_anonymous_u)\n"
	"  (userrole label_anonymous_u r)\n"
	"  (call lib.label (label_anonymous_u (s0 (cats)) (low high)))\n"
	"  (user clear_direct_u)\n"
	"  (userrole clear_direct_u r)\n"
	"  (userlevel clear_direct_u (s0))\n"
	"  (userrange clear_direct_u ((s0) (s1 (cats))))\n"
	"  (user clear_named_u)\n"
	"  (userrole clear_named_u r)\n"
	"  (call lib.clear (clear_named_u cats))\n"
	"  (user clear_anonymous_u)\n"
	"  (userrole clear_anonymous_u r)\n"
	"  (call lib.clear (clear_anonymous_u (cats))))\n";

/* the parameters "file" and "s0" have the names the arguments use */
static const char parameter_cil[] =
	"(macro grant ((type T) (class file) (classpermission P))\n"
	"  (allow T data_t P)\n"
	"  (allow T self (file (write))))\n"
	"(macro label ((user U) (sensitivity s0) (level L))\n"
	"  (userlevel U L)\n"
	"  (userrange U (L (s0 (c0 c1)))))\n"
	"(type direct_t)\n"
	"(roletype r direct_t)\n"
	"(allow direct_t data_t (file (read)))\n"
	"(allow direct_t self (dir (write)))\n"
	"(type anonymous_t)\n"
	"(roletype r anonymous_t)\n"
	"(call grant (anonymous_t dir (file (read))))\n"
	"(user direct_u)\n"
	"(userrole direct_u r)\n"
	"(userlevel direct_u (s0 (c0)))\n"
	"(userrange direct_u ((s0 (c0)) (s1 (c0 c1))))\n"
	"(user anonymous_u)\n"
	"(userrole anonymous_u r)\n"
	"(call label (anonymous_u s1 (s0 (c0))))\n";

/* the arguments of outer are used by the call of inner, not by a rule */
static const char nested_cil[] =
	"(block lib\n"
	"  (classmap ops (use))\n"
	"  (classmapping ops use (file (read write execute)))\n"
	"  (categoryset cats (c1))\n"
	"  (level low (s0))\n"
	"  (macro inner ((type T) (user U)\n"
	"                (classpermission P) (levelrange R))\n"
	"    (allow T data_t P)\n"
	"    (userlevel U (s0))\n"
	"    (userrange U R))\n"
	"  (macro outer ((type T) (user U)\n"
	"                (classpermission P) (level H))\n"
	"    (call inner (T U P (low H)))))\n"
	"(block app\n"
	"  (classmap ops (use))\n"
	"  (classmapping ops use (file (read)))\n"
	"  (categoryset cats (c0))\n"
	"  (type direct_t)\n"
	"  (roletype r direct_t)\n"
	"  (allow direct_t data_t (ops (use)))\n"
	"  (type anonymous_t)\n"
	"  (roletype r anonymous_t)\n"
	"  (user direct_u)\n"
	"  (userrole direct_u r)\n"
	"  (userlevel direct_u (s0))\n"
	"  (userrange direct_u (lib.low (s1 (cats))))\n"
	"  (user anonymous_u)\n"
	"  (userrole anonymous_u r)\n"
	"  (call lib.outer (anonymous_t anonymous_u\n"
	"                   (ops (use)) (s1 (cats)))))\n";

/*
 * The optional is disabled and what it declares is gone, so the names that
 * first resolve to app.ops, app.cats, app.low and app.high have to be resolved
 * again.
 */
static const char optional_cil[] =
	"(classmap ops (use))\n"
	"(classmapping ops use (file (read)))\n"
	"(categoryset cats (c0))\n"
	"(level low (s0))\n"
	"(level high (s0 (c0)))\n"
	"(macro grant ((type T) (classpermission P))\n"
	"  (allow T data_t P))\n"
	"(macro label ((user U) (level L) (levelrange R))\n"
	"  (userlevel U L)\n"
	"  (userrange U R))\n"
	"(macro clear ((user U) (categoryset C))\n"
	"  (userlevel U (s0))\n"
	"  (userrange U ((s0) (s1 (C)))))\n"
	"(block app\n"
	"  (optional disabled\n"
	"    (classmap ops (use))\n"
	"    (classmapping ops use (file (read write execute)))\n"
	"    (categoryset cats (c1))\n"
	"    (level low (s0))\n"
	"    (level high (s1 (c0 c1)))\n"
	"    (allow kernel_t missing_t (file (read))))\n"
	"  (type direct_t)\n"
	"  (roletype r direct_t)\n"
	"  (allow direct_t data_t (ops (use)))\n"
	"  (type anonymous_t)\n"
	"  (roletype r anonymous_t)\n"
	"  (call grant (anonymous_t (ops (use))))\n"
	"  (user label_direct_u)\n"
	"  (userrole label_direct_u r)\n"
	"  (userlevel label_direct_u (s0 (cats)))\n"
	"  (userrange label_direct_u (low high))\n"
	"  (user label_anonymous_u)\n"
	"  (userrole label_anonymous_u r)\n"
	"  (call label (label_anonymous_u (s0 (cats)) (low high)))\n"
	"  (user clear_direct_u)\n"
	"  (userrole clear_direct_u r)\n"
	"  (userlevel clear_direct_u (s0))\n"
	"  (userrange clear_direct_u ((s0) (s1 (cats))))\n"
	"  (user clear_anonymous_u)\n"
	"  (userrole clear_anonymous_u r)\n"
	"  (call clear (clear_anonymous_u (cats))))\n";

int cil_call_args_test_init(void)
{
	return 0;
}

int cil_call_args_test_cleanup(void)
{
	return 0;
}

static sepol_policydb_t *compile(const char *name, const char *policy)
{
	sepol_policydb_t *pdb = NULL;
	cil_db_t *db;

	cil_db_init(&db);
	if (cil_add_file(db, "base.cil", base_cil, strlen(base_cil)) ||
	    cil_add_file(db, name, policy, strlen(policy)) || cil_compile(db) ||
	    cil_build_policydb(db, &pdb))
		pdb = NULL;
	cil_db_destroy(&db);

	return pdb;
}

/* the permissions of tclass that type is allowed on data_t */
static uint32_t perms(policydb_t *p, const char *type, const char *tclass)
{
	type_datum_t *source = hashtab_search(p->p_types.table, type);
	type_datum_t *target = hashtab_search(p->p_types.table, "data_t");
	class_datum_t *cladatum = hashtab_search(p->p_classes.table, tclass);
	avtab_datum_t *datum;
	avtab_key_t key;

	CU_ASSERT_PTR_NOT_NULL_FATAL(source);
	CU_ASSERT_PTR_NOT_NULL_FATAL(target);
	CU_ASSERT_PTR_NOT_NULL_FATAL(cladatum);

	key.source_type = source->s.value;
	key.target_type = target->s.value;
	key.target_class = cladatum->s.value;
	key.specified = AVTAB_ALLOWED;
	datum = avtab_search(&p->te_avtab, &key);

	return datum ? datum->data : 0;
}

/* whether two users have the same default level and the same range */
static int same_label(policydb_t *p, const char *name1, const char *name2)
{
	user_datum_t *user1 = hashtab_search(p->p_users.table, name1);
	user_datum_t *user2 = hashtab_search(p->p_users.table, name2);

	CU_ASSERT_PTR_NOT_NULL_FATAL(user1);
	CU_ASSERT_PTR_NOT_NULL_FATAL(user2);

	return mls_level_eq(&user1->exp_dfltlevel, &user2->exp_dfltlevel) &&
	       mls_range_eq(&user1->exp_range, &user2->exp_range);
}

static void test_cil_call_args_namespace(void)
{
	sepol_policydb_t *pdb = compile("namespace.cil", namespace_cil);
	policydb_t *p;

	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	p = &pdb->p;

	/* the test shows nothing unless the names mean something else in lib */
	CU_ASSERT(perms(p, "lib.direct_t", "file") !=
		  perms(p, "app.direct_t", "file"));
	CU_ASSERT(!same_label(p, "lib.label_direct_u", "app.label_direct_u"));
	CU_ASSERT(!same_label(p, "lib.clear_direct_u", "app.clear_direct_u"));

	/* classpermission */
	CU_ASSERT(perms(p, "app.named_t", "file") ==
		  perms(p, "app.direct_t", "file"));
	CU_ASSERT(perms(p, "app.anonymous_t", "file") ==
		  perms(p, "app.direct_t", "file"));

	/* level and levelrange */
	CU_ASSERT(same_label(p, "app.label_named_u", "app.label_direct_u"));
	CU_ASSERT(same_label(p, "app.label_anonymous_u", "app.label_direct_u"));

	/* categoryset */
	CU_ASSERT(same_label(p, "app.clear_named_u", "app.clear_direct_u"));
	CU_ASSERT(same_label(p, "app.clear_anonymous_u", "app.clear_direct_u"));

	sepol_policydb_free(pdb);
}

static void test_cil_call_args_parameter(void)
{
	sepol_policydb_t *pdb = compile("parameter.cil", parameter_cil);
	policydb_t *p;

	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	p = &pdb->p;

	CU_ASSERT(perms(p, "direct_t", "file") != 0);
	CU_ASSERT(perms(p, "anonymous_t", "file") ==
		  perms(p, "direct_t", "file"));
	CU_ASSERT(perms(p, "anonymous_t", "dir") == 0);
	CU_ASSERT(same_label(p, "anonymous_u", "direct_u"));

	sepol_policydb_free(pdb);
}

static void test_cil_call_args_nested(void)
{
	sepol_policydb_t *pdb = compile("nested.cil", nested_cil);
	policydb_t *p;

	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	p = &pdb->p;

	CU_ASSERT(perms(p, "app.direct_t", "file") != 0);
	CU_ASSERT(perms(p, "app.anonymous_t", "file") ==
		  perms(p, "app.direct_t", "file"));
	CU_ASSERT(same_label(p, "app.anonymous_u", "app.direct_u"));

	sepol_policydb_free(pdb);
}

static void test_cil_call_args_optional(void)
{
	sepol_policydb_t *pdb = compile("optional.cil", optional_cil);
	policydb_t *p;

	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	p = &pdb->p;

	CU_ASSERT(perms(p, "app.direct_t", "file") != 0);
	CU_ASSERT(perms(p, "app.anonymous_t", "file") ==
		  perms(p, "app.direct_t", "file"));
	CU_ASSERT(same_label(p, "app.label_anonymous_u", "app.label_direct_u"));
	CU_ASSERT(same_label(p, "app.clear_anonymous_u", "app.clear_direct_u"));

	sepol_policydb_free(pdb);
}

/*
 * An anonymous argument that names something that a disabled optional
 * declares cannot be resolved: an optional with such a call is disabled
 * as well, and a policy with such a call outside of an optional is not
 * built.
 */
static void test_cil_call_args_disabled_declaration(void)
{
	static const char macros[] =
		"(allow kernel_t data_t (file (read)))\n"
		"(macro label ((user U) (level L) (levelrange R))\n"
		"  (userlevel U L)\n"
		"  (userrange U R))\n"
		"(macro clear ((user U) (categoryset C))\n"
		"  (userlevel U (s0))\n"
		"  (userrange U ((s0) (s1 (C)))))\n";
	static const char sens_alias[] =
		"(sensitivityalias gone) (sensitivityaliasactual gone s1)";
	static const char cat_alias[] =
		"(categoryalias gone) (categoryaliasactual gone c0)";
	static const char cat_set[] = "(categoryset gone (c0))";
	static const struct {
		const char *decl;
		const char *call;
	} tests[] = {
		{ sens_alias, "(call label (dep_u (s0) ((s0) (gone))))" },
		{ sens_alias, "(call label (dep_u (gone) ((s0) (s1))))" },
		{ cat_alias, "(call clear (dep_u (gone)))" },
		{ cat_set, "(call clear (dep_u (gone)))" },
		{ cat_set,
		  "(call label (dep_u (s0 (gone)) ((s0) (s1 (gone)))))" },
		{ cat_set, "(call label (dep_u (s0) ((s0) (s1 (gone)))))" },
	};
	sepol_policydb_t *pdb;
	char *policy;
	size_t i;

	for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		/* the declaration stays: the call is resolved */
		CU_ASSERT_FATAL(asprintf(&policy,
					 "%s"
					 "(optional kept %s)\n"
					 "(optional dependent\n"
					 "  (user dep_u)\n"
					 "  (userrole dep_u r)\n"
					 "  %s)\n",
					 macros, tests[i].decl,
					 tests[i].call) >= 0);
		pdb = compile("kept.cil", policy);
		free(policy);
		CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
		CU_ASSERT_PTR_NOT_NULL(
			hashtab_search(pdb->p.p_users.table, "dep_u"));
		sepol_policydb_free(pdb);

		/* the declaration goes, and the optional of the call */
		CU_ASSERT_FATAL(
			asprintf(
				&policy,
				"%s"
				"(optional disabled %s\n"
				"  (allow kernel_t missing_t (file (read))))\n"
				"(optional dependent\n"
				"  (user dep_u)\n"
				"  (userrole dep_u r)\n"
				"  %s)\n"
				"(optional independent\n"
				"  (user keep_u)\n"
				"  (userrole keep_u r)\n"
				"  (call label (keep_u (s0) ((s0) (s1 (c0))))))\n",
				macros, tests[i].decl, tests[i].call) >= 0);
		pdb = compile("disabled.cil", policy);
		free(policy);
		CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
		CU_ASSERT_PTR_NULL(
			hashtab_search(pdb->p.p_users.table, "dep_u"));
		CU_ASSERT_PTR_NOT_NULL(
			hashtab_search(pdb->p.p_users.table, "keep_u"));
		sepol_policydb_free(pdb);

		/* the declaration goes, and the call cannot */
		CU_ASSERT_FATAL(
			asprintf(&policy,
				 "%s"
				 "(optional disabled %s\n"
				 "  (allow kernel_t missing_t (file (read))))\n"
				 "(user dep_u)\n"
				 "(userrole dep_u r)\n"
				 "%s\n",
				 macros, tests[i].decl, tests[i].call) >= 0);
		pdb = compile("required.cil", policy);
		free(policy);
		CU_ASSERT_PTR_NULL(pdb);
		if (pdb)
			sepol_policydb_free(pdb);
	}
}

int cil_call_args_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_call_args_disabled_declaration",
				test_cil_call_args_disabled_declaration)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_call_args_namespace",
				test_cil_call_args_namespace)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_call_args_parameter",
				test_cil_call_args_parameter)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_call_args_nested",
				test_cil_call_args_nested)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_call_args_optional",
				test_cil_call_args_optional)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
