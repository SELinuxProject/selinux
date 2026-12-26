#include "test-cil-resolve.h"

#include "helpers.h"

#include <sepol/cil/cil.h>

#include <stdio.h>
#include <stdlib.h>

extern int mls;

int cil_resolve_test_init(void)
{
	return 0;
}

int cil_resolve_test_cleanup(void)
{
	return 0;
}

static sepol_policydb_t *test_compile_cil(const char *filename)
{
	sepol_policydb_t *pdb = NULL;
	cil_db_t *db = NULL;
	char *data = NULL;
	size_t size = 0;
	FILE *in, *mem;
	int c, rc;

	in = fopen(filename, "r");
	CU_ASSERT_PTR_NOT_NULL_FATAL(in);
	mem = open_memstream(&data, &size);
	CU_ASSERT_PTR_NOT_NULL_FATAL(mem);
	while ((c = fgetc(in)) != EOF)
		fputc(c, mem);
	fclose(in);
	CU_ASSERT_FATAL(fclose(mem) == 0);

	cil_db_init(&db);
	cil_set_mls(db, mls);
	rc = cil_add_file(db, filename, data, size);
	if (rc == SEPOL_OK)
		rc = cil_compile(db);
	if (rc == SEPOL_OK)
		rc = cil_build_policydb(db, &pdb);
	cil_db_destroy(&db);
	free(data);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	return pdb;
}

/* The permissions that source is allowed on files of type data_t. */
static uint32_t test_data_file_perms(policydb_t *p, const char *source)
{
	type_datum_t *stype = hashtab_search(p->p_types.table, source);
	type_datum_t *ttype = hashtab_search(p->p_types.table, "data_t");
	class_datum_t *cladatum = hashtab_search(p->p_classes.table, "file");
	avtab_key_t key;
	avtab_datum_t *avdatum;

	CU_ASSERT_PTR_NOT_NULL_FATAL(stype);
	CU_ASSERT_PTR_NOT_NULL_FATAL(ttype);
	CU_ASSERT_PTR_NOT_NULL_FATAL(cladatum);

	key.source_type = stype->s.value;
	key.target_type = ttype->s.value;
	key.target_class = cladatum->s.value;
	key.specified = AVTAB_ALLOWED;
	avdatum = avtab_search(&p->te_avtab, &key);

	return avdatum ? avdatum->data : 0;
}

/*
 * A tunableif in an in-statement uses the tunables that the same tunableif
 * written in the container of the in-statement uses. In the policy, each type
 * is allowed to read files of type data_t if that is the case, and also to
 * write them if another tunable was used.
 */
static void test_cil_resolve_in_tunableif(void)
{
	sepol_policydb_t *pdb;
	policydb_t *p;
	class_datum_t *cladatum;
	perm_datum_t *perdatum;
	uint32_t read_perm;

	pdb = test_compile_cil("policies/test-cil-resolve/in-tunableif.cil");
	p = &pdb->p;

	cladatum = hashtab_search(p->p_classes.table, "file");
	CU_ASSERT_PTR_NOT_NULL_FATAL(cladatum);
	perdatum = hashtab_search(cladatum->permissions.table, "read");
	CU_ASSERT_PTR_NOT_NULL_FATAL(perdatum);
	read_perm = UINT32_C(1) << (perdatum->s.value - 1);

	CU_ASSERT_EQUAL(test_data_file_perms(p, "app.inplace_t"), read_perm);
	CU_ASSERT_EQUAL(test_data_file_perms(p, "app.before_t"), read_perm);
	CU_ASSERT_EQUAL(test_data_file_perms(p, "app.after_t"), read_perm);
	CU_ASSERT_EQUAL(test_data_file_perms(p, "app.optional_t"), read_perm);
	CU_ASSERT_EQUAL(test_data_file_perms(p, "app.sub.nested_t"), read_perm);
	CU_ASSERT_EQUAL(test_data_file_perms(p, "app.global_t"), read_perm);
	CU_ASSERT_EQUAL(test_data_file_perms(p, "app.other_t"), read_perm);
	CU_ASSERT_EQUAL(test_data_file_perms(p, "app.kept_t"), read_perm);
	CU_ASSERT_PTR_NULL(hashtab_search(p->p_types.table, "app.disabled_t"));

	sepol_policydb_free(pdb);
}

int cil_resolve_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_resolve_in_tunableif",
				test_cil_resolve_in_tunableif)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
