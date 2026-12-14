#include "test-module-to-cil.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/module_to_cil.h>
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
	FILE *out;

	/*
	 * sepol_module_policydb_to_cil() overwrites pdb->name for POLICY_BASE
	 * without freeing any existing name set by read_source_policy().
	 */
	free(pdb->name);
	pdb->name = NULL;

	out = open_memstream(&buf, len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	CU_ASSERT(sepol_module_policydb_to_cil(out, pdb, 1) == 0);
	CU_ASSERT_FATAL(fclose(out) == 0);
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

int module_to_cil_add_tests(CU_pSuite suite)
{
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
	return 0;
}
