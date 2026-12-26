#include "test-filename-trans.h"

#include <sepol/errcodes.h>
#include <sepol/policydb/policydb.h>

/* type and class values, only used as indices by policydb_filetrans_insert() */
#define INSTALL_T 1
#define USERADD_T 2
#define PASSWD_T 3
#define ETC_T 4
#define CONF_T 5
#define SHADOW_T 6
#define FILE_CLASS 1

int filename_trans_test_init(void)
{
	return 0;
}

int filename_trans_test_cleanup(void)
{
	return 0;
}

/*
 * A name-based type transition is stored as one datum per result type, each
 * holding the set of source types.  A source type that already has a result
 * must be found whatever the position of its datum, also when the datum of
 * the new result comes first:
 *
 *     type_transition install_t etc_t:file conf_t "shadow";
 *     type_transition useradd_t etc_t:file shadow_t "shadow";
 *     type_transition useradd_t etc_t:file conf_t "shadow";
 */
static void test_filename_trans_insert_conflict(void)
{
	policydb_t p;
	filename_trans_key_t key;
	const filename_trans_datum_t *datum;
	uint32_t otype;
	char name[] = "shadow";
	int rc;

	CU_ASSERT_FATAL(policydb_init(&p) == 0);

	rc = policydb_filetrans_insert(&p, INSTALL_T, ETC_T, FILE_CLASS, name,
				       NULL, CONF_T, NULL);
	CU_ASSERT_EQUAL(rc, SEPOL_OK);
	rc = policydb_filetrans_insert(&p, USERADD_T, ETC_T, FILE_CLASS, name,
				       NULL, SHADOW_T, NULL);
	CU_ASSERT_EQUAL(rc, SEPOL_OK);

	/* conflict with the second datum, the first one has the new result */
	otype = 0;
	rc = policydb_filetrans_insert(&p, USERADD_T, ETC_T, FILE_CLASS, name,
				       NULL, CONF_T, &otype);
	CU_ASSERT_EQUAL(rc, SEPOL_EEXIST);
	CU_ASSERT_EQUAL(otype, SHADOW_T);

	/* duplicate of the rule in the second datum */
	otype = 0;
	rc = policydb_filetrans_insert(&p, USERADD_T, ETC_T, FILE_CLASS, name,
				       NULL, SHADOW_T, &otype);
	CU_ASSERT_EQUAL(rc, SEPOL_EEXIST);
	CU_ASSERT_EQUAL(otype, SHADOW_T);

	/* a new source type is still added to the datum of its result */
	rc = policydb_filetrans_insert(&p, PASSWD_T, ETC_T, FILE_CLASS, name,
				       NULL, SHADOW_T, NULL);
	CU_ASSERT_EQUAL(rc, SEPOL_OK);

	CU_ASSERT_EQUAL(p.filename_trans_count, 3);

	key.ttype = ETC_T;
	key.tclass = FILE_CLASS;
	key.name = name;
	datum = hashtab_search(p.filename_trans, (hashtab_key_t)&key);
	CU_ASSERT_PTR_NOT_NULL_FATAL(datum);
	CU_ASSERT_EQUAL(datum->otype, CONF_T);
	CU_ASSERT_EQUAL(ebitmap_cardinality(&datum->stypes), 1);
	CU_ASSERT_TRUE(ebitmap_get_bit(&datum->stypes, INSTALL_T - 1));

	datum = datum->next;
	CU_ASSERT_PTR_NOT_NULL_FATAL(datum);
	CU_ASSERT_EQUAL(datum->otype, SHADOW_T);
	CU_ASSERT_EQUAL(ebitmap_cardinality(&datum->stypes), 2);
	CU_ASSERT_TRUE(ebitmap_get_bit(&datum->stypes, USERADD_T - 1));
	CU_ASSERT_TRUE(ebitmap_get_bit(&datum->stypes, PASSWD_T - 1));

	CU_ASSERT_PTR_NULL(datum->next);

	policydb_destroy(&p);
}

int filename_trans_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "filename_trans_insert_conflict",
				test_filename_trans_insert_conflict)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
