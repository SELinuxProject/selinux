#include "test-cil-blockabstract.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/hashtab.h>

#include <string.h>

extern int mls;

/* kernel_t is the first type of the policy. */
static const char base[] = "(class file (read write))\n"
			   "(classorder (file))\n"
			   "(sid kernel)\n"
			   "(sidorder (kernel))\n"
			   "(category c0)\n"
			   "(categoryorder (c0))\n"
			   "(sensitivity s0)\n"
			   "(sensitivityorder (s0))\n"
			   "(user u)\n"
			   "(role r)\n"
			   "(userrole u r)\n"
			   "(userlevel u (s0))\n"
			   "(userrange u ((s0) (s0)))\n"
			   "(type kernel_t)\n"
			   "(roletype r kernel_t)\n"
			   "(sidcontext kernel (u r kernel_t ((s0) (s0))))\n"
			   "(type data_t)\n"
			   "(roletype r data_t)\n"
			   "(type reader_t)\n"
			   "(roletype r reader_t)\n"
			   "(typeattribute readers)\n"
			   "(allow readers data_t (file (read)))\n";

/* The sub-block is a direct child of the abstract block. */
static const char child[] = "(block t\n"
			    "  (blockabstract t)\n"
			    "  (block sub\n"
			    "    (type reader_t)\n"
			    "    (block rules\n"
			    "      (typeattributeset readers (reader_t)))))\n"
			    "(block b\n"
			    "  (blockinherit t.sub.rules))\n";

/* The sub-block is added to the abstract block by an in-statement. */
static const char in[] = "(block t\n"
			 "  (blockabstract t))\n"
			 "(in t\n"
			 "  (block sub\n"
			 "    (type reader_t)\n"
			 "    (block rules\n"
			 "      (typeattributeset readers (reader_t)))))\n"
			 "(block b\n"
			 "  (blockinherit t.sub.rules))\n";

/* The sub-block is inside a high-level language line mark. */
static const char linemark[] = "(block t\n"
			       "  (blockabstract t)\n"
			       ";;* lmx 1 sub.te\n"
			       "  (block sub\n"
			       "    (type reader_t)\n"
			       "    (block rules\n"
			       "      (typeattributeset readers (reader_t))))\n"
			       ";;* lme\n"
			       ")\n"
			       "(block b\n"
			       "  (blockinherit t.sub.rules))\n";

int cil_blockabstract_test_init(void)
{
	return 0;
}

int cil_blockabstract_test_cleanup(void)
{
	return 0;
}

/* Return the permissions of class file that source is allowed on data_t. */
static uint32_t allowed_on_data(policydb_t *p, const char *source)
{
	const type_datum_t *stype, *ttype;
	const class_datum_t *tclass;
	const avtab_datum_t *avdatum;
	const ebitmap_t *sattrs, *tattrs;
	ebitmap_node_t *snode, *tnode;
	avtab_key_t avkey;
	unsigned int i, j;
	uint32_t allowed = 0;

	stype = hashtab_search(p->p_types.table, source);
	CU_ASSERT_PTR_NOT_NULL_FATAL(stype);
	ttype = hashtab_search(p->p_types.table, "data_t");
	CU_ASSERT_PTR_NOT_NULL_FATAL(ttype);
	tclass = hashtab_search(p->p_classes.table, "file");
	CU_ASSERT_PTR_NOT_NULL_FATAL(tclass);

	sattrs = &p->type_attr_map[stype->s.value - 1];
	tattrs = &p->type_attr_map[ttype->s.value - 1];
	avkey.target_class = tclass->s.value;
	avkey.specified = AVTAB_ALLOWED;
	ebitmap_for_each_positive_bit(sattrs, snode, i) {
		ebitmap_for_each_positive_bit(tattrs, tnode, j) {
			avkey.source_type = i + 1;
			avkey.target_type = j + 1;
			avdatum = avtab_search(&p->te_avtab, &avkey);
			if (avdatum)
				allowed |= avdatum->data;
		}
	}

	return allowed;
}

/*
 * Names are not resolved to declarations in an abstract block, so the
 * inherited typeattributeset statement must refer to the global reader_t.
 * If the sub-block of the abstract block is not treated as abstract as well,
 * the statement refers to the reader_t declared in the sub-block, which is
 * not part of the policy, and the first type of the policy ends up in the
 * attribute instead.
 */
static void test_sub_block(const char *name, const char *cil)
{
	cil_db_t *db = NULL;
	sepol_policydb_t *sepol_db = NULL;
	const class_datum_t *tclass;
	const perm_datum_t *perm;
	uint32_t read_perm;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, name, cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_build_policydb(db, &sepol_db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	tclass = hashtab_search(sepol_db->p.p_classes.table, "file");
	CU_ASSERT_PTR_NOT_NULL_FATAL(tclass);
	perm = hashtab_search(tclass->permissions.table, "read");
	CU_ASSERT_PTR_NOT_NULL_FATAL(perm);
	read_perm = UINT32_C(1) << (perm->s.value - 1);

	CU_ASSERT_EQUAL(allowed_on_data(&sepol_db->p, "reader_t"), read_perm);
	CU_ASSERT_EQUAL(allowed_on_data(&sepol_db->p, "kernel_t"), 0);

	sepol_policydb_free(sepol_db);
	cil_db_destroy(&db);
}

static void test_cil_blockabstract_child(void)
{
	test_sub_block("child.cil", child);
}

static void test_cil_blockabstract_in(void)
{
	test_sub_block("in.cil", in);
}

static void test_cil_blockabstract_linemark(void)
{
	test_sub_block("linemark.cil", linemark);
}

int cil_blockabstract_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_blockabstract_child",
				test_cil_blockabstract_child)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_blockabstract_in",
				test_cil_blockabstract_in)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_blockabstract_linemark",
				test_cil_blockabstract_linemark)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
