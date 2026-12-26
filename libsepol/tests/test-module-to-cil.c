#include "test-module-to-cil.h"
#include "test-module-to-cil-roles.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>
#include <sepol/kernel_to_conf.h>
#include <sepol/module_to_cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int mls;

int module_to_cil_test_init(void)
{
	return 0;
}

int module_to_cil_test_cleanup(void)
{
	return 0;
}

static int quiet_cil_logs;

static void test_cil_log_handler(int lvl, const char *msg)
{
	(void)lvl;
	if (!quiet_cil_logs)
		fprintf(stderr, "%s", msg);
}

static int compile_cil_buf(const char *buf, size_t len, const char *extra_cil,
			   int quiet)
{
	cil_db_t *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int rc;

	quiet_cil_logs = quiet;
	cil_set_log_handler(test_cil_log_handler);

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "test.cil", buf, len);
	if (rc == SEPOL_OK && extra_cil)
		rc = cil_add_file(db, "extra.cil", extra_cil,
				  strlen(extra_cil));
	if (rc == SEPOL_OK)
		rc = cil_compile(db);
	if (rc == SEPOL_OK)
		rc = cil_build_policydb(db, &pdb);

	sepol_policydb_free(pdb);
	cil_db_destroy(&db);
	quiet_cil_logs = 0;

	return rc;
}

static char *module_to_cil_buf(policydb_t *pdb, size_t *len)
{
	char *buf = NULL;
	char *name = pdb->name;
	FILE *out;

	/* a base policy that is read from source has the name of its file */
	CU_ASSERT_PTR_NOT_NULL(name);

	out = open_memstream(&buf, len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(sepol_module_policydb_to_cil(out, pdb, 1) == 0);
	CU_ASSERT_FATAL(fclose(out) == 0);

	/* which it keeps, while the CIL calls it "base" */
	CU_ASSERT_PTR_EQUAL(pdb->name, name);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	return buf;
}

static int has_cil_line_with(const char *buf, const char *prefix,
			     const char *suffix)
{
	const char *line = buf;

	while (line && *line) {
		const char *nl = strchr(line, '\n');
		size_t line_len = nl ? (size_t)(nl - line) : strlen(line);
		size_t pre_len = strlen(prefix);
		size_t suf_len = strlen(suffix);

		if (line_len >= pre_len + suf_len &&
		    strncmp(line, prefix, pre_len) == 0 &&
		    strncmp(line + line_len - suf_len, suffix, suf_len) == 0)
			return 1;

		if (!nl)
			break;
		line = nl + 1;
	}

	return 0;
}

/*
 * Silence expected parser warnings when loading test policies that
 * intentionally use negative-only type sets.
 */
static int load_policy_quiet(policydb_t *p, const char *policy_name)
{
	int saved_stderr, devnull, rc;

	fflush(stderr);
	saved_stderr = dup(STDERR_FILENO);
	devnull = open("/dev/null", O_WRONLY);
	if (saved_stderr >= 0 && devnull >= 0) {
		if (dup2(devnull, STDERR_FILENO) < 0) {
			close(saved_stderr);
			saved_stderr = -1;
		}
	}
	if (devnull >= 0)
		close(devnull);

	rc = test_load_policy(p, POLICY_BASE, mls, "test-module-to-cil",
			      policy_name);

	fflush(stderr);
	if (saved_stderr >= 0) {
		(void)dup2(saved_stderr, STDERR_FILENO);
		close(saved_stderr);
	}

	return rc;
}

/*
 * A type set with only negative types ({ -type1 }) and no flags expands to
 * the empty set in expand.c. module_to_cil must emit an empty attribute
 * rather than (not (type1 )), matching expand.c for allow, neverallow, and
 * conditional rules.
 */
static void test_module_to_cil_negset_without_positive(void)
{
	policydb_t basemod, expanded;
	char *buf = NULL;
	size_t len = 0;

	if (load_policy_quiet(&basemod, "typeset.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	CU_ASSERT(expand_module(NULL, &basemod, &expanded, 0, 1) == 0);

	buf = module_to_cil_buf(&basemod, &len);
	CU_ASSERT_PTR_NULL(strstr(buf, "(typeattributeset "));
	CU_ASSERT_PTR_NULL(strstr(buf, "(not (type1"));
	CU_ASSERT(compile_cil_buf(buf, len, NULL, 0) == SEPOL_OK);

	free(buf);
	policydb_destroy(&basemod);
	policydb_destroy(&expanded);
}

/*
 * A complemented negative-only type set (~{ -type1 }) expands to ~empty = all
 * in expand.c. module_to_cil must emit (all) rather than (not (not (type1 ))).
 */
static void test_module_to_cil_comp_negset_without_positive(void)
{
	policydb_t basemod;
	char *buf = NULL;
	size_t len = 0;

	if (load_policy_quiet(&basemod, "typeset-comp.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	buf = module_to_cil_buf(&basemod, &len);
	CU_ASSERT(has_cil_line_with(buf, "(typeattributeset ", " (all))"));
	CU_ASSERT_PTR_NULL(strstr(buf, "(not (not"));
	CU_ASSERT(compile_cil_buf(buf, len, NULL, 0) == SEPOL_OK);

	/* ~{ -type1 } matches all types, including type2. */
	CU_ASSERT(compile_cil_buf(buf, len,
				  "(allow type2 self (process (fork)))",
				  1) != SEPOL_OK);

	free(buf);
	policydb_destroy(&basemod);
}

/*
 * A type set with TYPE_STAR and a non-empty negset expands to all types
 * except negset in expand.c. module_to_cil must emit (not (<negset>)) rather
 * than invalid "(all)(not (<negset>))".
 */
static void test_module_to_cil_star_with_negset(void)
{
	policydb_t basemod;
	char *buf = NULL;
	size_t len = 0;
	avrule_t *na_rule;

	if (load_policy_quiet(&basemod, "typeset-comp.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	na_rule = basemod.global->branch_list->avrules;
	while (na_rule && na_rule->specified != AVRULE_NEVERALLOW)
		na_rule = na_rule->next;
	CU_ASSERT_PTR_NOT_NULL_FATAL(na_rule);

	/* Switch the neverallow's stypes from TYPE_COMP to TYPE_STAR + negset={type1}. */
	na_rule->stypes.flags = TYPE_STAR;

	buf = module_to_cil_buf(&basemod, &len);
	CU_ASSERT(has_cil_line_with(buf, "(typeattributeset ",
				    " (not (type1 )))"));
	CU_ASSERT_PTR_NULL(strstr(buf, "(all)(not"));

	/* type1 is excluded by negset; type2 is matched by TYPE_STAR \ {type1}. */
	CU_ASSERT(compile_cil_buf(buf, len,
				  "(allow type1 self (process (fork)))",
				  0) == SEPOL_OK);
	CU_ASSERT(compile_cil_buf(buf, len,
				  "(allow type2 self (process (fork)))",
				  1) != SEPOL_OK);

	free(buf);
	policydb_destroy(&basemod);
}

static char *policy_to_cil(int policy_type, const char *policy, size_t *len)
{
	policydb_t p;
	char *buf = NULL;
	FILE *out;

	if (test_load_policy(&p, policy_type, mls, "test-module-to-cil",
			     policy))
		CU_FAIL_FATAL("Failed to load policy");

	out = open_memstream(&buf, len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(sepol_module_policydb_to_cil(out, &p, 0) == 0);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	policydb_destroy(&p);

	return buf;
}

static int type_exists(sepol_policydb_t *pdb, const char *name)
{
	return hashtab_search(pdb->p.p_types.table, name) != NULL;
}

/*
 * Convert a base and a module whose optional blocks each require a symbol
 * without using it, compile both as CIL and check that exactly the blocks
 * with a requirement that the base meets are enabled.
 */
static void do_optional_requires(const char *base, int req_met)
{
	sepol_policydb_t *pdb = NULL;
	cil_db_t *db = NULL;
	char *base_cil, *mod_cil;
	size_t base_len, mod_len;
	int rc;

	base_cil = policy_to_cil(POLICY_BASE, base, &base_len);
	mod_cil = policy_to_cil(POLICY_MOD, "modreq-unused-opt.conf", &mod_len);

	/* CIL logs why it disables an optional block; that is expected here. */
	quiet_cil_logs = 1;
	cil_set_log_handler(test_cil_log_handler);

	cil_db_init(&db);
	cil_set_mls(db, mls);
	rc = cil_add_file(db, "base", base_cil, base_len);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "module", mod_cil, mod_len);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	CU_ASSERT_FATAL(cil_compile(db) == SEPOL_OK);
	CU_ASSERT_FATAL(cil_build_policydb(db, &pdb) == SEPOL_OK);

	CU_ASSERT(type_exists(pdb, "mod_global_t"));
	CU_ASSERT(type_exists(pdb, "mod_opt_bool_t") == req_met);
	CU_ASSERT(type_exists(pdb, "mod_opt_tunable_t") == req_met);
	CU_ASSERT(type_exists(pdb, "mod_opt_obj_t") == req_met);
	CU_ASSERT(type_exists(pdb, "mod_opt_perm_t") == req_met);
	if (mls) {
		CU_ASSERT(type_exists(pdb, "mod_opt_sens_t") == req_met);
		CU_ASSERT(type_exists(pdb, "mod_opt_cat_t") == req_met);
	}

	sepol_policydb_free(pdb);
	cil_db_destroy(&db);
	quiet_cil_logs = 0;
	free(mod_cil);
	free(base_cil);
}

static void test_module_to_cil_optional_requires(void)
{
	do_optional_requires("base-metreq.conf", 1);
	do_optional_requires("base-notmetreq.conf", 0);
}

/*
 * A requirement that the optional block uses itself needs no extra
 * statement, and the requirements of the global scope are left alone.
 */
static void test_module_to_cil_used_requires(void)
{
	char *mod_cil;
	size_t mod_len;

	mod_cil = policy_to_cil(POLICY_MOD, "modreq-used-opt.conf", &mod_len);

	CU_ASSERT_PTR_NOT_NULL(strstr(mod_cil, "(booleanif (bool_req)\n"));
	CU_ASSERT_PTR_NULL(strstr(mod_cil, "cil_gen_require"));

	free(mod_cil);
}

/* Convert a source policy to CIL the way hll/pp converts a policy module. */
static void source_policy_to_cil(const char *policy_name, char **buf,
				 size_t *len)
{
	policydb_t basemod;
	FILE *out;

	if (load_policy_quiet(&basemod, policy_name))
		CU_FAIL_FATAL("Failed to load policy");

	out = open_memstream(buf, len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(sepol_module_policydb_to_cil(out, &basemod, 0) == 0);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(*buf);

	policydb_destroy(&basemod);
}

/* Compile CIL to a kernel policy; *pdb is only set on success. */
static int cil_to_policy(const char *buf, size_t len, int disable_neverallow,
			 sepol_policydb_t **pdb)
{
	cil_db_t *db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_disable_neverallow(db, disable_neverallow);

	rc = cil_add_file(db, "policy.cil", buf, len);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_build_policydb(db, pdb);

	cil_db_destroy(&db);
	return rc;
}

/* Is src allowed, directly or through attributes, to write tgt files? */
static int file_write_allowed(policydb_t *p, const char *src, const char *tgt)
{
	type_datum_t *stype, *ttype;
	class_datum_t *cls;
	perm_datum_t *perm;
	avtab_datum_t *avd;
	ebitmap_t *sattrs, *tattrs;
	ebitmap_node_t *snode, *tnode;
	avtab_key_t key;
	unsigned int i, j;

	stype = hashtab_search(p->p_types.table, src);
	CU_ASSERT_PTR_NOT_NULL_FATAL(stype);
	ttype = hashtab_search(p->p_types.table, tgt);
	CU_ASSERT_PTR_NOT_NULL_FATAL(ttype);
	cls = hashtab_search(p->p_classes.table, "file");
	CU_ASSERT_PTR_NOT_NULL_FATAL(cls);
	perm = hashtab_search(cls->permissions.table, "write");
	CU_ASSERT_PTR_NOT_NULL_FATAL(perm);

	sattrs = &p->type_attr_map[stype->s.value - 1];
	tattrs = &p->type_attr_map[ttype->s.value - 1];
	key.target_class = cls->s.value;
	key.specified = AVTAB_ALLOWED;

	ebitmap_for_each_positive_bit(sattrs, snode, i) {
		ebitmap_for_each_positive_bit(tattrs, tnode, j) {
			key.source_type = i + 1;
			key.target_type = j + 1;
			avd = avtab_search(&p->te_avtab, &key);
			if (avd && (avd->data & (1U << (perm->s.value - 1))))
				return 1;
		}
	}

	return 0;
}

/*
 * A type set with excluded types but nothing to exclude them from is empty.
 * The CIL writer must not turn it into "every type but the excluded ones".
 */
static void test_module_to_cil_typeset_negset(void)
{
	sepol_policydb_t *pdb = NULL;
	policydb_t *p;
	char *buf = NULL;
	size_t len = 0;

	source_policy_to_cil("typeset-negset.conf", &buf, &len);

	CU_ASSERT_FATAL(cil_to_policy(buf, len, 0, &pdb) == SEPOL_OK);
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	p = &pdb->p;

	/* { -test1_neg_t } */
	CU_ASSERT(!file_write_allowed(p, "test1_src_t", "test1_neg_t"));
	CU_ASSERT(!file_write_allowed(p, "test1_src_t", "test1_src_t"));
	CU_ASSERT(!file_write_allowed(p, "test1_src_t", "other_t"));

	/* { self -test2_neg_t } */
	CU_ASSERT(file_write_allowed(p, "test2_src_t", "test2_src_t"));
	CU_ASSERT(!file_write_allowed(p, "test2_src_t", "test2_neg_t"));
	CU_ASSERT(!file_write_allowed(p, "test2_src_t", "other_t"));

	/* { test3_a -test3_neg_t } */
	CU_ASSERT(file_write_allowed(p, "test3_src_t", "test3_pos_t"));
	CU_ASSERT(!file_write_allowed(p, "test3_src_t", "test3_neg_t"));
	CU_ASSERT(!file_write_allowed(p, "test3_src_t", "other_t"));

	sepol_policydb_free(pdb);
	free(buf);
}

/*
 * The complement of such an empty type set is every type, so a neverallow
 * rule using it must still catch a violation after the conversion to CIL.
 */
static void test_module_to_cil_typeset_negset_comp(void)
{
	sepol_policydb_t *pdb = NULL;
	char *buf = NULL;
	size_t len = 0;

	source_policy_to_cil("typeset-negset-comp.conf", &buf, &len);

	/* the policy is valid apart from the neverallow violation */
	CU_ASSERT(cil_to_policy(buf, len, 1, &pdb) == SEPOL_OK);
	sepol_policydb_free(pdb);
	pdb = NULL;

	CU_ASSERT(cil_to_policy(buf, len, 0, &pdb) != SEPOL_OK);
	sepol_policydb_free(pdb);

	free(buf);
}

/* Does the kernel policy give the role the type? -1 if it has not both. */
static int role_has_type(const policydb_t *p, const char *role,
			 const char *type)
{
	const role_datum_t *r = hashtab_search(p->p_roles.table, role);
	const type_datum_t *t = hashtab_search(p->p_types.table, type);

	if (!r || !t)
		return -1;
	return ebitmap_get_bit(&r->types.types, t->s.value - 1);
}

/*
 * The types of a role that are given with an excluded type are written to
 * CIL as one generated attribute. No scope knows of that attribute, and the
 * statement that gives it to the role must not be left out for that: the
 * policy built from the CIL has to give each role the types that expanding
 * the module gives it.
 */
static void test_module_to_cil_role_types_negset(void)
{
	static const struct {
		const char *role;
		const char *type;
		int expected;
	} cases[] = {
		{ "system_r", "kernel_t", 1 },
		{ "system_r", "init_t", 1 },
		{ "system_r", "app_t", 1 },
		{ "system_r", "file_t", 0 },
		/* { domain -kernel_t } and file_t */
		{ "staff_r", "kernel_t", 0 },
		{ "staff_r", "init_t", 1 },
		{ "staff_r", "app_t", 1 },
		{ "staff_r", "file_t", 1 },
		/* the attribute of user_r: { domain file_t -init_t } */
		{ "user_r", "kernel_t", 1 },
		{ "user_r", "init_t", 0 },
		{ "user_r", "app_t", 1 },
		{ "user_r", "file_t", 1 },
		/* { domain -app_t } in an optional block */
		{ "opt_r", "kernel_t", 1 },
		{ "opt_r", "init_t", 1 },
		{ "opt_r", "app_t", 0 },
		{ "opt_r", "file_t", 0 },
		/* init_t, and the same in a disabled optional block */
		{ "off_r", "kernel_t", 0 },
		{ "off_r", "init_t", 1 },
		{ "off_r", "app_t", 0 },
		{ "off_r", "file_t", 0 },
	};
	policydb_t basemod, expanded;
	sepol_policydb_t *pdb = NULL;
	char *buf = NULL;
	size_t len = 0;
	unsigned int i;

	source_policy_to_cil("role-types-negset.conf", &buf, &len);
	CU_ASSERT_FATAL(cil_to_policy(buf, len, 0, &pdb) == SEPOL_OK);
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);

	if (load_policy_quiet(&basemod, "role-types-negset.conf"))
		CU_FAIL_FATAL("Failed to load policy");
	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link the base module");
	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize the policy");
	if (expand_module(NULL, &basemod, &expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand the base module");

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		int direct =
			role_has_type(&expanded, cases[i].role, cases[i].type);
		int via_cil =
			role_has_type(&pdb->p, cases[i].role, cases[i].type);

		if (direct != cases[i].expected || via_cil != cases[i].expected)
			printf("role %s, type %s: expected %d, expanded %d, through CIL %d\n",
			       cases[i].role, cases[i].type, cases[i].expected,
			       direct, via_cil);
		CU_ASSERT(direct == cases[i].expected);
		CU_ASSERT(via_cil == cases[i].expected);
	}

	policydb_destroy(&expanded);
	policydb_destroy(&basemod);
	sepol_policydb_free(pdb);
	free(buf);
}

/* The rules of a kernel policy as the text of a policy.conf. */
static char *kernel_policy_to_conf(policydb_t *p)
{
	char *buf = NULL;
	size_t len = 0;
	FILE *out;

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(sepol_kernel_policydb_to_conf(out, p) == 0);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	return buf;
}

/*
 * An optional block in the first branch of one that is disabled does not
 * apply, whether its own requirements are met or not: linking must not
 * enable its else branch, and the CIL of the linked policy has no rule of
 * either branch. An else branch applies where its block is not in a
 * disabled one.
 */
static void test_module_to_cil_linked_nested_else(void)
{
	static const struct {
		const char *rule; /* the start of a line of the policy.conf */
		int expected;
	} cases[] = {
		{ "allow test1_t off_t", 0 },
		{ "allow test2_t off_t", 0 },
		{ "allow test3_t off_t", 0 },
		{ "allow test4_t on_t:file { read };", 1 },
		{ "allow test4_t on_t:process { transition };", 1 },
		{ "allow test4_t off_t", 0 },
		{ "allow test5_t on_t:file { read };", 1 },
		{ "allow test5_t off_t", 0 },
		{ "allow test6_t on_t:file { read };", 1 },
		{ "allow test6_t off_t", 0 },
	};
	policydb_t basemod, expanded;
	sepol_policydb_t *pdb = NULL;
	char *cil, *direct, *via_cil;
	size_t len = 0;
	unsigned int i;

	if (test_load_policy(&basemod, POLICY_BASE, mls, "test-module-to-cil",
			     "nested-else.conf"))
		CU_FAIL_FATAL("Failed to load policy");
	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link the base module");

	cil = module_to_cil_buf(&basemod, &len);
	CU_ASSERT_FATAL(cil_to_policy(cil, len, 0, &pdb) == SEPOL_OK);
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);

	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize the policy");
	if (expand_module(NULL, &basemod, &expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand the base module");

	direct = kernel_policy_to_conf(&expanded);
	via_cil = kernel_policy_to_conf(&pdb->p);

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		int expected = cases[i].expected;
		int in_direct = has_cil_line_with(direct, cases[i].rule, "");
		int in_via_cil = has_cil_line_with(via_cil, cases[i].rule, "");

		if (in_direct != expected || in_via_cil != expected)
			printf("\"%s\": expected %d, expanded %d, through CIL %d\n",
			       cases[i].rule, expected, in_direct, in_via_cil);
		CU_ASSERT(in_direct == expected);
		CU_ASSERT(in_via_cil == expected);
	}

	free(via_cil);
	free(direct);
	policydb_destroy(&expanded);
	policydb_destroy(&basemod);
	sepol_policydb_free(pdb);
	free(cil);
}

/*
 * Linking enables the else branch of an optional block whose requirements
 * are not met. The CIL of the linked policy must then have the rules of
 * the else branch and none of the disabled one: the policy built from it
 * has to have the rules that expanding the linked policy gives.
 */
static void test_module_to_cil_linked_optional_else(void)
{
	static const struct {
		const char *rule; /* the start of a line of the policy.conf */
		int expected;
		int mls_only;
	} cases[] = {
		/* Test 1: the block is disabled */
		{ "allow app_t on_t:file { write };", 1, 0 },
		{ "allow app_t off_t:file", 0, 0 },
		{ "type_transition app_t file_t:file on_t \"on\";", 1, 0 },
		{ "type_transition app_t file_t:file off_t", 0, 0 },
		{ "allow system_r on_r;", 1, 0 },
		{ "allow system_r off_r", 0, 0 },
		{ "role_transition system_r on_t:process on_r;", 1, 0 },
		{ "role_transition system_r off_t", 0, 0 },
		{ "range_transition app_t on_t:process s1", 1, 1 },
		{ "range_transition app_t off_t", 0, 1 },
		/* the rules of its conditional are indented */
		{ "    allow app_t on_t:file { read };", 1, 0 },
		{ "    allow app_t off_t:file", 0, 0 },
		/* Test 2: the block is enabled */
		{ "allow init_t on_t:file { write };", 1, 0 },
		{ "allow init_t off_t:file", 0, 0 },
		/* Test 3: the block is disabled and has no else branch */
		{ "allow kernel_t off_t:file", 0, 0 },
	};
	policydb_t basemod, expanded;
	sepol_policydb_t *pdb = NULL;
	char *cil, *direct, *via_cil;
	size_t len = 0;
	unsigned int i;

	if (test_load_policy(&basemod, POLICY_BASE, mls, "test-module-to-cil",
			     "optional-else.conf"))
		CU_FAIL_FATAL("Failed to load policy");
	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link the base module");

	/*
	 * The disabled branch also has a rule for the type it requires,
	 * which the CIL compiler could not resolve.
	 */
	cil = module_to_cil_buf(&basemod, &len);
	CU_ASSERT_FATAL(cil_to_policy(cil, len, 0, &pdb) == SEPOL_OK);
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);

	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize the policy");
	if (expand_module(NULL, &basemod, &expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand the base module");

	direct = kernel_policy_to_conf(&expanded);
	via_cil = kernel_policy_to_conf(&pdb->p);

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		int expected = cases[i].expected && (mls || !cases[i].mls_only);
		int in_direct = has_cil_line_with(direct, cases[i].rule, "");
		int in_via_cil = has_cil_line_with(via_cil, cases[i].rule, "");

		if (in_direct != expected || in_via_cil != expected)
			printf("\"%s\": expected %d, expanded %d, through CIL %d\n",
			       cases[i].rule, expected, in_direct, in_via_cil);
		CU_ASSERT(in_direct == expected);
		CU_ASSERT(in_via_cil == expected);
	}

	free(via_cil);
	free(direct);
	policydb_destroy(&expanded);
	policydb_destroy(&basemod);
	sepol_policydb_free(pdb);
	free(cil);
}

/*
 * A range of categories is one item of the category list of a level and
 * needs parentheses of its own, also where it is the only item. Without
 * them, the CIL of a level with a range next to anything else does not
 * compile. The levels of users and of range transitions in the policy built
 * from the CIL have to be those of the expanded policy.
 */
static void test_module_to_cil_level_cat_range(void)
{
	/* lines of the policy.conf of the kernel policy */
	static const char *const rules[] = {
		"range_transition init_t exec_t:process s0 - s0:c0.c2,c4;",
		"range_transition kernel_t exec_t:process s0:c1,c3.c5 - s0:c0.c5;",
		"user first_u roles system_r level s0 range s0 - s0:c0.c2,c4;",
		"user last_u roles system_r level s0:c1,c3.c5 range s0:c1,c3.c5 - s0:c0.c5;",
		"user twice_u roles system_r level s0 range s0 - s0:c0,c1,c3.c5;",
		"user only_u roles system_r level s0:c1.c3 range s0:c1.c3 - s0:c1.c3;",
		"user single_u roles system_r level s0:c1 range s0:c1 - s0:c1,c3,c5;",
	};
	policydb_t basemod, expanded;
	sepol_policydb_t *pdb = NULL;
	char *cil = NULL, *direct, *via_cil;
	size_t len = 0;
	unsigned int i;

	/* There are no levels to write without MLS. */
	if (!mls)
		return;

	source_policy_to_cil("level-cat-range.conf", &cil, &len);
	CU_ASSERT_FATAL(cil_to_policy(cil, len, 0, &pdb) == SEPOL_OK);
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);

	if (load_policy_quiet(&basemod, "level-cat-range.conf"))
		CU_FAIL_FATAL("Failed to load policy");
	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link the base module");
	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize the policy");
	if (expand_module(NULL, &basemod, &expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand the base module");

	direct = kernel_policy_to_conf(&expanded);
	via_cil = kernel_policy_to_conf(&pdb->p);

	for (i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
		int in_direct = has_cil_line_with(direct, rules[i], "");
		int in_via_cil = has_cil_line_with(via_cil, rules[i], "");

		if (!in_direct || !in_via_cil)
			printf("\"%s\": expanded %d, through CIL %d\n",
			       rules[i], in_direct, in_via_cil);
		CU_ASSERT(in_direct);
		CU_ASSERT(in_via_cil);
	}

	free(via_cil);
	free(direct);
	policydb_destroy(&expanded);
	policydb_destroy(&basemod);
	sepol_policydb_free(pdb);
	free(cil);
}

/* What stands for the module in the name of a generated type attribute */
static char *typeattr_prefix(const char *cil)
{
	const char *end = strstr(cil, "_typeattr_");
	const char *start = end;

	CU_ASSERT_PTR_NOT_NULL_FATAL(end);
	while (start > cil && start[-1] != ' ' && start[-1] != '(')
		start--;

	return strndup(start, end - start);
}

/*
 * The generated names start with the name of the module and are numbered
 * from 1 in each module that hll/pp converts. They must not start the same
 * for module names that differ only in characters that a CIL name cannot
 * have, since CIL can merge two type attributes of the same name. In this
 * program the numbers go on from one conversion to the next, so the test
 * looks at the start of the names.
 */
static void test_module_to_cil_module_names(void)
{
	static const struct {
		const char *policy;
		const char *name;
		const char *prefix;
	} mods[] = {
		/* a name of letters, digits and '_' is used as it is */
		{ "name-underscore.conf", "site_keys", "site_keys" },
		{ "name-hyphen.conf", "site-keys", "site-2Dkeys" },
		{ "name-dot.conf", "site.keys", "site-2Ekeys" },
	};
	char *base_cil, *cil, *prefix;
	size_t base_len, len;
	sepol_policydb_t *pdb = NULL;
	cil_db_t *db = NULL;
	policydb_t mod;
	FILE *out;
	unsigned int i;

	base_cil = policy_to_cil(POLICY_BASE, "base-metreq.conf", &base_len);

	cil_db_init(&db);
	cil_set_mls(db, mls);
	CU_ASSERT_FATAL(cil_add_file(db, "base", base_cil, base_len) ==
			SEPOL_OK);

	for (i = 0; i < sizeof(mods) / sizeof(mods[0]); i++) {
		if (test_load_policy(&mod, POLICY_MOD, mls,
				     "test-module-to-cil", mods[i].policy))
			CU_FAIL_FATAL("Failed to load policy");

		cil = NULL;
		out = open_memstream(&cil, &len);
		CU_ASSERT_PTR_NOT_NULL_FATAL(out);
		CU_ASSERT(sepol_module_policydb_to_cil(out, &mod, 0) == 0);
		CU_ASSERT_FATAL(fclose(out) == 0);
		CU_ASSERT_PTR_NOT_NULL_FATAL(cil);

		/* the module itself keeps its name */
		CU_ASSERT_STRING_EQUAL(mod.name, mods[i].name);
		policydb_destroy(&mod);

		prefix = typeattr_prefix(cil);
		CU_ASSERT_PTR_NOT_NULL_FATAL(prefix);
		CU_ASSERT_STRING_EQUAL(prefix, mods[i].prefix);
		free(prefix);

		CU_ASSERT_FATAL(cil_add_file(db, mods[i].policy, cil, len) ==
				SEPOL_OK);
		free(cil);
	}

	/* the generated names are valid in CIL */
	CU_ASSERT(cil_compile(db) == SEPOL_OK);
	CU_ASSERT(cil_build_policydb(db, &pdb) == SEPOL_OK);

	sepol_policydb_free(pdb);
	cil_db_destroy(&db);
	free(base_cil);
}

/*
 * An alias of a sensitivity or of a category has the value of the one that
 * it is an alias of and is not in the tables of names by value. It has to
 * be declared in the CIL all the same, or a module that requires the alias
 * does not resolve against the base.
 */
static void test_module_to_cil_mls_aliases(void)
{
	size_t len = 0;
	char *buf = policy_to_cil(POLICY_BASE, "mls-alias.conf", &len);

	if (mls) {
		CU_ASSERT_PTR_NOT_NULL(strstr(buf, "(sensitivity s1)\n"));
		CU_ASSERT_PTR_NOT_NULL(
			strstr(buf, "(sensitivityalias sens_alias)\n"));
		CU_ASSERT_PTR_NOT_NULL(strstr(
			buf, "(sensitivityaliasactual sens_alias s1)\n"));
		CU_ASSERT_PTR_NOT_NULL(strstr(buf, "(category c1)\n"));
		CU_ASSERT_PTR_NOT_NULL(
			strstr(buf, "(categoryalias cat_alias)\n"));
		CU_ASSERT_PTR_NOT_NULL(
			strstr(buf, "(categoryaliasactual cat_alias c1)\n"));
		/* the categories of a level are those of the sensitivity */
		CU_ASSERT_PTR_NOT_NULL(
			strstr(buf, "(sensitivitycategory s1 ("));
		CU_ASSERT_PTR_NULL(
			strstr(buf, "(sensitivitycategory sens_alias ("));
		/* and the CIL is a policy in which the aliases can be used */
		CU_ASSERT(compile_cil_buf(
				  buf, len,
				  "(rangetransition sys_isid sys_isid process"
				  " ((s0) (sens_alias (cat_alias))))\n",
				  0) == SEPOL_OK);
	}

	free(buf);
}

int module_to_cil_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "module_to_cil_linked_role_types",
				test_module_to_cil_linked_role_types)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "module_to_cil_negset_without_positive",
				test_module_to_cil_negset_without_positive)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL ==
	    CU_add_test(suite, "module_to_cil_comp_negset_without_positive",
			test_module_to_cil_comp_negset_without_positive)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "module_to_cil_star_with_negset",
				test_module_to_cil_star_with_negset)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "module_to_cil_optional_requires",
				test_module_to_cil_optional_requires)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "module_to_cil_used_requires",
				test_module_to_cil_used_requires)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "module_to_cil_typeset_negset",
				test_module_to_cil_typeset_negset)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "module_to_cil_typeset_negset_comp",
				test_module_to_cil_typeset_negset_comp)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "module_to_cil_role_types_negset",
				test_module_to_cil_role_types_negset)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "module_to_cil_linked_nested_else",
				test_module_to_cil_linked_nested_else)) {
		CU_cleanup_registry();
		return CU_get_error();
	}

	if (NULL == CU_add_test(suite, "module_to_cil_linked_optional_else",
				test_module_to_cil_linked_optional_else)) {
		CU_cleanup_registry();
		return CU_get_error();
	}

	if (NULL == CU_add_test(suite, "module_to_cil_level_cat_range",
				test_module_to_cil_level_cat_range)) {
		CU_cleanup_registry();
		return CU_get_error();
	}

	if (NULL == CU_add_test(suite, "module_to_cil_module_names",
				test_module_to_cil_module_names)) {
		CU_cleanup_registry();
		return CU_get_error();
	}

	if (NULL == CU_add_test(suite, "module_to_cil_mls_aliases",
				test_module_to_cil_mls_aliases)) {
		CU_cleanup_registry();
		return CU_get_error();
	}

	return 0;
}
