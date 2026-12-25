#include "test-cil-copy.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/hashtab.h>

#include <stdint.h>
#include <string.h>

extern int mls;

/* The smallest base policy the CIL compiler accepts, without any class. */
static const char base_cil[] =
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(category c0)\n"
	"(categoryorder (c0))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(sensitivitycategory s0 (c0))\n"
	"(user u)\n"
	"(role r)\n"
	"(userrole u r)\n"
	"(userlevel u (s0))\n"
	"(userrange u ((s0) (s0)))\n"
	"(type kernel_t)\n"
	"(roletype r kernel_t)\n"
	"(sidcontext kernel (u r kernel_t ((s0) (s0))))\n"
	"(type data_t)\n";

/* A class map and rules using it that are copied by a blockinherit. */
static const char classmap_cil[] =
	"(class file (read write execute))\n"
	"(classorder (file))\n"
	"(block template\n"
	"    (blockabstract template)\n"
	"    (classmap ops (view edit run))\n"
	"    (classmapping ops view (file (read)))\n"
	"    (classmapping ops edit (file (write)))\n"
	"    (classmapping ops run (file (execute)))\n"
	"    (type or_t)\n"
	"    (type and_t)\n"
	"    (type not_t)\n"
	"    (type all_t)\n"
	"    (allow or_t data_t (ops (or (view) (edit))))\n"
	"    (allow and_t data_t (ops (and (view) (view))))\n"
	"    (allow not_t data_t (ops (not (view))))\n"
	"    (allow all_t data_t (ops (all))))\n"
	"(block inherited\n"
	"    (blockinherit template))\n";

/* A class and its common that are copied out of a tunableif. */
static const char class_cil[] =
	"(tunable copy true)\n"
	"(tunableif copy\n"
	"    (true\n"
	"        (common comm (ioctl getattr))\n"
	"        (class file (read write execute))\n"
	"        (classcommon file comm)))\n"
	"(classorder (file))\n"
	"(type or_t)\n"
	"(type not_t)\n"
	"(type all_t)\n"
	"(allow or_t data_t (file (or (read) (ioctl))))\n"
	"(allow not_t data_t (file (not (read ioctl))))\n"
	"(allow all_t data_t (file (all)))\n";

int cil_copy_test_init(void)
{
	return 0;
}

int cil_copy_test_cleanup(void)
{
	return 0;
}

/* Compile the base policy together with the given policy. */
static sepol_policydb_t *compile_cil(const char *policy)
{
	sepol_policydb_t *pdb = NULL;
	cil_db_t *db = NULL;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	if (cil_add_file(db, "base.cil", base_cil, strlen(base_cil)) ||
	    cil_add_file(db, "policy.cil", policy, strlen(policy)) ||
	    cil_compile(db) || cil_build_policydb(db, &pdb)) {
		sepol_policydb_free(pdb);
		pdb = NULL;
	}

	cil_db_destroy(&db);

	return pdb;
}

/* Return the access vector bit of a permission of class file. */
static uint32_t file_perm(policydb_t *p, const char *name)
{
	class_datum_t *cls;
	perm_datum_t *perm;

	cls = hashtab_search(p->p_classes.table, "file");
	CU_ASSERT_PTR_NOT_NULL_FATAL(cls);

	perm = hashtab_search(cls->permissions.table, name);
	if (perm == NULL && cls->comdatum != NULL)
		perm = hashtab_search(cls->comdatum->permissions.table, name);
	CU_ASSERT_PTR_NOT_NULL_FATAL(perm);

	return UINT32_C(1) << (perm->s.value - 1);
}

/* Return the permissions the source type is allowed on data_t:file. */
static uint32_t file_allowed(policydb_t *p, const char *source)
{
	class_datum_t *cls;
	type_datum_t *stype, *ttype;
	avtab_datum_t *avd;
	avtab_key_t key;

	cls = hashtab_search(p->p_classes.table, "file");
	CU_ASSERT_PTR_NOT_NULL_FATAL(cls);
	stype = hashtab_search(p->p_types.table, source);
	CU_ASSERT_PTR_NOT_NULL_FATAL(stype);
	ttype = hashtab_search(p->p_types.table, "data_t");
	CU_ASSERT_PTR_NOT_NULL_FATAL(ttype);

	key.source_type = stype->s.value;
	key.target_type = ttype->s.value;
	key.target_class = cls->s.value;
	key.specified = AVTAB_ALLOWED;

	avd = avtab_search(&p->te_avtab, &key);

	return avd ? avd->data : 0;
}

/*
 * The copy of a class map must keep the numbers of its permissions, otherwise
 * a permission expression is evaluated with every permission on the same bit
 * and e.g. "or" selects all permissions of the class map.
 */
static void test_cil_copy_classmap(void)
{
	sepol_policydb_t *pdb;
	policydb_t *p;
	uint32_t rd, wr, ex;

	pdb = compile_cil(classmap_cil);
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	p = &pdb->p;

	rd = file_perm(p, "read");
	wr = file_perm(p, "write");
	ex = file_perm(p, "execute");

	CU_ASSERT_EQUAL(file_allowed(p, "inherited.or_t"), rd | wr);
	CU_ASSERT_EQUAL(file_allowed(p, "inherited.and_t"), rd);
	CU_ASSERT_EQUAL(file_allowed(p, "inherited.not_t"), wr | ex);
	CU_ASSERT_EQUAL(file_allowed(p, "inherited.all_t"), rd | wr | ex);

	sepol_policydb_free(pdb);
}

/*
 * The copy of a class must keep the numbers and the count of its permissions,
 * which are both adjusted when the class is associated with a common.
 */
static void test_cil_copy_class(void)
{
	sepol_policydb_t *pdb;
	policydb_t *p;
	uint32_t io, ga, rd, wr, ex;

	pdb = compile_cil(class_cil);
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	p = &pdb->p;

	io = file_perm(p, "ioctl");
	ga = file_perm(p, "getattr");
	rd = file_perm(p, "read");
	wr = file_perm(p, "write");
	ex = file_perm(p, "execute");

	CU_ASSERT_EQUAL(file_allowed(p, "or_t"), io | rd);
	CU_ASSERT_EQUAL(file_allowed(p, "not_t"), ga | wr | ex);
	CU_ASSERT_EQUAL(file_allowed(p, "all_t"), io | ga | rd | wr | ex);

	sepol_policydb_free(pdb);
}

int cil_copy_add_tests(CU_pSuite suite)
{
	if (NULL ==
	    CU_add_test(suite, "cil_copy_classmap", test_cil_copy_classmap)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_copy_class", test_cil_copy_class)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
