#include "test-cil-blockabstract.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/hashtab.h>

#include <stdio.h>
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

#define TEMPLATE                                         \
	"  (block passwords\n"                           \
	"    (blockabstract passwords)\n"                \
	"    (type secret)\n"                            \
	"    (allow process data_t (file (write)))\n"    \
	"    (block inner\n"                             \
	"      (blockabstract inner)\n"                  \
	"      (type deep)\n"                            \
	"      (allow process data_t (file (write))))\n" \
	"    (block plain\n"                             \
	"      (type flat)\n"                            \
	"      (allow process data_t (file (write)))))\n"

#define PERM_READ 1
#define PERM_WRITE 2

/*
 * A template inside of a block that is inherited is copied with it, but
 * nothing inherits the copy: its rules must not reach the policy. Each
 * policy gives what its types may do on data_t and which types it must not
 * have.
 */
static const struct {
	const char *name;
	const char *cil;
	struct {
		const char *type;
		int perms;
	} allowed[3];
	const char *absent[4];
} nested[] = {
	{ "template in an ordinary block",
	  "(block service\n"
	  "  (type process)\n" TEMPLATE ")\n"
	  "(block ftp\n"
	  "  (blockinherit service))\n"
	  "(block login\n"
	  "  (type process)\n"
	  "  (blockinherit service.passwords))\n",
	  { { "service.process", 0 },
	    { "ftp.process", 0 },
	    { "login.process", PERM_WRITE } },
	  { "ftp.passwords.secret", "ftp.passwords.plain.flat",
	    "ftp.passwords.inner.deep", "login.inner.deep" } },
	{ "template in a template",
	  "(block service\n"
	  "  (blockabstract service)\n"
	  "  (type process)\n"
	  "  (allow process data_t (file (read)))\n" TEMPLATE ")\n"
	  "(block ftp\n"
	  "  (blockinherit service))\n",
	  { { "ftp.process", PERM_READ } },
	  { "ftp.passwords.secret", "service.process" } },
	{ "statement beside the template",
	  "(block service\n"
	  "  (blockabstract service)\n"
	  "  (blockabstract passwords)\n"
	  "  (type process)\n"
	  "  (block passwords\n"
	  "    (allow process data_t (file (write)))))\n"
	  "(block ftp\n"
	  "  (blockinherit service))\n",
	  { { "ftp.process", 0 } },
	  { NULL } },
	{ "ordinary sub-block is copied",
	  "(block service\n"
	  "  (blockabstract service)\n"
	  "  (type process)\n"
	  "  (block sub\n"
	  "    (type flat)\n"
	  "    (allow process data_t (file (write)))))\n"
	  "(block ftp\n"
	  "  (blockinherit service))\n",
	  { { "ftp.process", PERM_WRITE }, { "ftp.sub.flat", 0 } },
	  { NULL } },
	{ "inherited twice, the last block first",
	  "(block c\n"
	  "  (blockinherit ftp))\n"
	  "(block ftp\n"
	  "  (blockinherit service))\n"
	  "(block service\n"
	  "  (type process)\n" TEMPLATE ")\n",
	  { { "c.process", 0 }, { "ftp.process", 0 } },
	  { "c.passwords.secret", "ftp.passwords.secret" } },
	{ "inherited twice, the first block first",
	  "(block service\n"
	  "  (type process)\n" TEMPLATE ")\n"
	  "(block ftp\n"
	  "  (blockinherit service))\n"
	  "(block c\n"
	  "  (blockinherit ftp))\n",
	  { { "c.process", 0 }, { "ftp.process", 0 } },
	  { "c.passwords.secret", "ftp.passwords.secret" } },
	/* The inheriting block keeps what its own block of the name has */
	{ "merged with a block of the inheriting block",
	  "(block service\n"
	  "  (type process)\n" TEMPLATE ")\n"
	  "(block ftp\n"
	  "  (blockinherit service)\n"
	  "  (block passwords\n"
	  "    (type own)\n"
	  "    (allow process data_t (file (read)))\n"
	  "    (block plain\n"
	  "      (allow own data_t (file (read))))))\n",
	  { { "ftp.process", PERM_READ }, { "ftp.passwords.own", PERM_READ } },
	  { "ftp.passwords.secret", "ftp.passwords.plain.flat",
	    "ftp.passwords.inner.deep" } },
	{ "merged, and so is a template inside of the template",
	  "(block service\n"
	  "  (type process)\n" TEMPLATE ")\n"
	  "(block ftp\n"
	  "  (blockinherit service)\n"
	  "  (block passwords\n"
	  "    (allow process data_t (file (read)))\n"
	  "    (block inner\n"
	  "      (type mine)\n"
	  "      (allow mine data_t (file (read))))))\n",
	  { { "ftp.process", PERM_READ },
	    { "ftp.passwords.inner.mine", PERM_READ } },
	  { "ftp.passwords.secret", "ftp.passwords.inner.deep" } },
	{ "merged, the inheriting block first",
	  "(block ftp\n"
	  "  (block passwords\n"
	  "    (allow process data_t (file (read))))\n"
	  "  (blockinherit service))\n"
	  "(block service\n"
	  "  (type process)\n" TEMPLATE ")\n",
	  { { "ftp.process", PERM_READ } },
	  { "ftp.passwords.secret", "ftp.passwords.plain.flat" } },
	/* A statement of the inheriting block names a block in the copy */
	{ "merged, and a block of the copy named",
	  "(block service\n"
	  "  (type process)\n" TEMPLATE ")\n"
	  "(block ftp\n"
	  "  (blockabstract passwords.plain)\n"
	  "  (blockinherit service)\n"
	  "  (block passwords\n"
	  "    (allow process data_t (file (read)))))\n",
	  { { "ftp.process", PERM_READ } },
	  { "ftp.passwords.secret", "ftp.passwords.plain.flat" } },
	{ "merged with an ordinary block of another inherited block",
	  "(block one\n"
	  "  (blockabstract one)\n" TEMPLATE ")\n"
	  "(block two\n"
	  "  (blockabstract two)\n"
	  "  (block passwords\n"
	  "    (type own)\n"
	  "    (allow process data_t (file (read)))))\n"
	  "(block ftp\n"
	  "  (type process)\n"
	  "  (blockinherit one)\n"
	  "  (blockinherit two))\n"
	  "(block www\n"
	  "  (type process)\n"
	  "  (blockinherit two)\n"
	  "  (blockinherit one))\n",
	  { { "ftp.process", PERM_READ },
	    { "www.process", PERM_READ },
	    { "www.passwords.own", 0 } },
	  { "ftp.passwords.secret", "www.passwords.secret" } },
	{ "merged with a template of another inherited block",
	  "(block one\n"
	  "  (blockabstract one)\n" TEMPLATE ")\n"
	  "(block two\n"
	  "  (blockabstract two)\n"
	  "  (block passwords\n"
	  "    (blockabstract passwords)\n"
	  "    (type second)\n"
	  "    (allow process data_t (file (write)))))\n"
	  "(block ftp\n"
	  "  (type process)\n"
	  "  (blockinherit one)\n"
	  "  (blockinherit two))\n",
	  { { "ftp.process", 0 } },
	  { "ftp.passwords.secret", "ftp.passwords.inner.deep",
	    "ftp.passwords.second" } },
	/* As before: a statement of the inheriting block for a copied block */
	{ "copied block named by the inheriting block",
	  "(block service\n"
	  "  (blockabstract service)\n"
	  "  (type process)\n"
	  "  (block sub\n"
	  "    (allow process data_t (file (write)))))\n"
	  "(block ftp\n"
	  "  (blockinherit service)\n"
	  "  (blockabstract sub))\n",
	  { { "ftp.process", 0 } },
	  { NULL } },
};

static void test_cil_blockabstract_nested(void)
{
	/* A policy needs a rule */
	static const char rule[] = "(allow kernel_t self (file (read)))\n";
	char message[128];
	size_t i, j;

	for (i = 0; i < sizeof(nested) / sizeof(nested[0]); i++) {
		cil_db_t *db = NULL;
		sepol_policydb_t *sepol_db = NULL;
		const class_datum_t *tclass;
		const perm_datum_t *perm;
		uint32_t bits[2], expected, allowed;
		FILE *out;
		int rc, pass;

		/* The resolved tree can be written, and the policy built */
		for (pass = 0; pass < 2; pass++) {
			cil_db_init(&db);
			cil_set_mls(db, mls);
			rc = cil_add_file(db, "base.cil", base, strlen(base));
			CU_ASSERT_FATAL(rc == SEPOL_OK);
			rc = cil_add_file(db, "rule.cil", rule, strlen(rule));
			CU_ASSERT_FATAL(rc == SEPOL_OK);
			rc = cil_add_file(db, nested[i].name, nested[i].cil,
					  strlen(nested[i].cil));
			CU_ASSERT_FATAL(rc == SEPOL_OK);
			if (pass == 1)
				break;
			out = fopen("/dev/null", "w");
			CU_ASSERT_PTR_NOT_NULL_FATAL(out);
			rc = cil_write_resolve_ast(out, db);
			fclose(out);
			cil_db_destroy(&db);
			snprintf(message, sizeof(message), "%s: written",
				 nested[i].name);
			CU_assertImplementation(rc == SEPOL_OK, __LINE__,
						message, __FILE__, "",
						CU_FALSE);
		}

		rc = cil_compile(db);
		snprintf(message, sizeof(message), "%s: compiled",
			 nested[i].name);
		CU_assertImplementation(rc == SEPOL_OK, __LINE__, message,
					__FILE__, "", CU_FALSE);
		if (rc != SEPOL_OK) {
			cil_db_destroy(&db);
			continue;
		}
		rc = cil_build_policydb(db, &sepol_db);
		CU_ASSERT_FATAL(rc == SEPOL_OK);

		tclass = hashtab_search(sepol_db->p.p_classes.table, "file");
		CU_ASSERT_PTR_NOT_NULL_FATAL(tclass);
		perm = hashtab_search(tclass->permissions.table, "read");
		CU_ASSERT_PTR_NOT_NULL_FATAL(perm);
		bits[0] = UINT32_C(1) << (perm->s.value - 1);
		perm = hashtab_search(tclass->permissions.table, "write");
		CU_ASSERT_PTR_NOT_NULL_FATAL(perm);
		bits[1] = UINT32_C(1) << (perm->s.value - 1);

		for (j = 0; j < 3 && nested[i].allowed[j].type; j++) {
			expected = 0;
			if (nested[i].allowed[j].perms & PERM_READ)
				expected |= bits[0];
			if (nested[i].allowed[j].perms & PERM_WRITE)
				expected |= bits[1];
			allowed = allowed_on_data(&sepol_db->p,
						  nested[i].allowed[j].type);
			snprintf(message, sizeof(message), "%s: %s",
				 nested[i].name, nested[i].allowed[j].type);
			CU_assertImplementation(allowed == expected, __LINE__,
						message, __FILE__, "",
						CU_FALSE);
		}

		for (j = 0; j < 4 && nested[i].absent[j]; j++) {
			snprintf(message, sizeof(message), "%s: no %s",
				 nested[i].name, nested[i].absent[j]);
			CU_assertImplementation(
				hashtab_search(sepol_db->p.p_types.table,
					       nested[i].absent[j]) == NULL,
				__LINE__, message, __FILE__, "", CU_FALSE);
		}

		sepol_policydb_free(sepol_db);
		cil_db_destroy(&db);
	}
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
	if (NULL == CU_add_test(suite, "cil_blockabstract_nested",
				test_cil_blockabstract_nested)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
