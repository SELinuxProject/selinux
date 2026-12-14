#include "test-cil.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/policydb.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

extern int mls;

static const char base_policy[] =
	"(class CLASS (PERM))\n"
	"(classorder (CLASS))\n"
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(user USER)\n"
	"(role ROLE)\n"
	"(category CAT)\n"
	"(categoryorder (CAT))\n"
	"(sensitivity SENS)\n"
	"(sensitivityorder (SENS))\n"
	"(sensitivitycategory SENS (CAT))\n"
	"(roletype ROLE t1)\n"
	"(userrole USER ROLE)\n"
	"(userlevel USER (SENS))\n"
	"(userrange USER ((SENS)(SENS (CAT))))\n"
	"(sidcontext SID (USER ROLE t1 ((SENS)(SENS))))\n";

/* A type attribute that is kept in the binary policy. */
static const char kept_attribute[] = "(typeattribute ATTR)\n"
				     "(typeattributeset ATTR (t1 t2))\n"
				     "(expandtypeattribute (ATTR) false)\n";

/* Set while a test compiles a policy that is expected to be rejected. */
static int expect_error;

static void log_handler(int lvl __attribute__((unused)), const char *msg)
{
	if (!expect_error)
		fprintf(stderr, "%s", msg);
}

int cil_test_init(void)
{
	cil_set_log_handler(log_handler);
	return 0;
}

int cil_test_cleanup(void)
{
	return 0;
}

/*
 * Compile a CIL policy that declares the types t1 to t<ntypes>, which get the
 * type values 1 to ntypes, optionally followed by a kept type attribute, which
 * gets the next value. Its only rule is (allow t<ntypes> t2 (CLASS (PERM))).
 */
static int compile_policy(unsigned int ntypes, int with_attribute,
			  sepol_policydb_t **pdb)
{
	cil_db_t *db = NULL;
	char *text = NULL;
	size_t len = 0;
	unsigned int i;
	FILE *f;
	int rc;

	f = open_memstream(&text, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(f);
	fputs(base_policy, f);
	for (i = 1; i <= ntypes; i++)
		fprintf(f, "(type t%u)\n", i);
	if (with_attribute)
		fputs(kept_attribute, f);
	fprintf(f, "(allow t%u t2 (CLASS (PERM)))\n", ntypes);
	CU_ASSERT_FATAL(fclose(f) == 0);

	cil_db_init(&db);
	cil_set_mls(db, mls);
	CU_ASSERT_FATAL(cil_add_file(db, "test-cil", text, len) == SEPOL_OK);
	CU_ASSERT_FATAL(cil_compile(db) == SEPOL_OK);

	*pdb = NULL;
	rc = cil_build_policydb(db, pdb);

	cil_db_destroy(&db);
	free(text);
	return rc;
}

static void check_accepted(unsigned int ntypes, int with_attribute)
{
	sepol_policydb_t *pdb;
	const type_datum_t *type;
	avtab_key_t key;
	char name[16];

	CU_ASSERT_FATAL(compile_policy(ntypes, with_attribute, &pdb) ==
			SEPOL_OK);
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);

	/* The one rule must be stored for the type the source names. */
	snprintf(name, sizeof(name), "t%u", ntypes);
	type = hashtab_search(pdb->p.p_types.table, name);
	CU_ASSERT_PTR_NOT_NULL_FATAL(type);
	CU_ASSERT_EQUAL(type->s.value, ntypes);

	key.source_type = ntypes;
	key.target_type = 2;
	key.target_class = 1;
	key.specified = AVTAB_ALLOWED;
	CU_ASSERT_EQUAL(pdb->p.te_avtab.nel, 1);
	CU_ASSERT_PTR_NOT_NULL(avtab_search(&pdb->p.te_avtab, &key));

	if (with_attribute) {
		type = hashtab_search(pdb->p.p_types.table, "ATTR");
		CU_ASSERT_PTR_NOT_NULL_FATAL(type);
		CU_ASSERT_EQUAL(type->flavor, TYPE_ATTRIB);
		CU_ASSERT_EQUAL(type->s.value, ntypes + 1);
	}

	sepol_policydb_free(pdb);
}

static void check_rejected(unsigned int ntypes, int with_attribute)
{
	sepol_policydb_t *pdb;
	int rc;

	expect_error = 1;
	rc = compile_policy(ntypes, with_attribute, &pdb);
	expect_error = 0;

	CU_ASSERT_NOT_EQUAL(rc, SEPOL_OK);
	if (rc == SEPOL_OK)
		sepol_policydb_free(pdb);
}

/*
 * The source and target type of an avtab key are 16 bits wide. A policy with
 * more types and kept attributes than that must be rejected: their values
 * would be truncated and the rules stored for other types.
 */
static void test_cil_type_limit(void)
{
	check_accepted(UINT16_MAX, 0);
	check_rejected(UINT16_MAX + 1, 0);
	check_rejected(UINT16_MAX + 2, 0);
}

static void test_cil_typeattribute_limit(void)
{
	check_accepted(UINT16_MAX - 1, 1);
	check_rejected(UINT16_MAX, 1);
}

int cil_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_type_limit", test_cil_type_limit)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_typeattribute_limit",
				test_cil_typeattribute_limit)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
