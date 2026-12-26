#include "test-cil-classmap.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/constraint.h>
#include <sepol/policydb/hashtab.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

/* The rules are written on the classmap files; each test maps it itself. */
static const char base[] =
	"(class file (read write))\n"
	"(class dir (read write))\n"
	"(classorder (file dir))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(category c0)\n"
	"(categoryorder (c0))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(user u)\n"
	"(role r)\n"
	"(role r2)\n"
	"(userrole u r)\n"
	"(userlevel u (s0))\n"
	"(userrange u ((s0) (s0)))\n"
	"(type kernel_t)\n"
	"(roletype r kernel_t)\n"
	"(sidcontext kernel (u r kernel_t ((s0) (s0))))\n"
	"(type tmp_t)\n"
	"(type log_t)\n"
	"(allow kernel_t tmp_t (file (read)))\n"
	"(classmap files (rd wr))\n"
	"(typetransition kernel_t tmp_t files \"log\" log_t)\n"
	"(roletransition r tmp_t files r2)\n"
	"(validatetrans files (eq u1 u2))\n"
	"(boolean b true)\n"
	"(booleanif b\n"
	"  (true (typetransition kernel_t log_t files tmp_t))\n"
	"  (false (typetransition kernel_t log_t files log_t)))\n";

/* Three ways to map files so that file and dir are each reached twice. */

static const char direct[] = "(classmapping files rd (file (read)))\n"
			     "(classmapping files rd (dir (read)))\n"
			     "(classmapping files wr (file (write)))\n"
			     "(classmapping files wr (dir (write)))\n";

static const char named[] = "(classpermission rd_set)\n"
			    "(classpermissionset rd_set (file (read)))\n"
			    "(classpermissionset rd_set (dir (read)))\n"
			    "(classpermission wr_set)\n"
			    "(classpermissionset wr_set (file (write)))\n"
			    "(classpermissionset wr_set (dir (write)))\n"
			    "(classmapping files rd rd_set)\n"
			    "(classmapping files wr wr_set)\n";

static const char nested[] = "(classmap inner (rw))\n"
			     "(classmapping inner rw (file (read write)))\n"
			     "(classmapping inner rw (dir (read write)))\n"
			     "(classmapping files rd (inner (rw)))\n"
			     "(classmapping files wr (inner (rw)))\n";

int cil_classmap_test_init(void)
{
	return 0;
}

int cil_classmap_test_cleanup(void)
{
	return 0;
}

static unsigned int count_str(const char *buf, const char *str)
{
	unsigned int count = 0;

	while ((buf = strstr(buf, str)) != NULL) {
		buf += strlen(str);
		count++;
	}

	return count;
}

static unsigned int count_validatetrans(policydb_t *p, const char *class)
{
	const class_datum_t *tclass;
	const constraint_node_t *node;
	unsigned int count = 0;

	tclass = hashtab_search(p->p_classes.table, class);
	CU_ASSERT_PTR_NOT_NULL_FATAL(tclass);

	for (node = tclass->validatetrans; node; node = node->next)
		count++;

	return count;
}

/*
 * However many classmappings lead to a class, a rule written on the classmap
 * has to be applied to that class exactly once.
 */
static void test_rules_once_per_class(const char *name, const char *cil)
{
	static const char *const rules[] = {
		"type_transition kernel_t tmp_t : file log_t \"log\";\n",
		"type_transition kernel_t tmp_t : dir log_t \"log\";\n",
		"role_transition r tmp_t : file r2;\n",
		"role_transition r tmp_t : dir r2;\n",
		"validatetrans file ",
		"validatetrans dir ",
		"type_transition kernel_t log_t : file tmp_t;\n",
		"type_transition kernel_t log_t : dir tmp_t;\n",
		"type_transition kernel_t log_t : file log_t;\n",
		"type_transition kernel_t log_t : dir log_t;\n",
	};
	cil_db_t *db = NULL;
	sepol_policydb_t *sepol_db = NULL;
	char *buf = NULL;
	void *image = NULL;
	size_t i, len = 0;
	FILE *out;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, name, cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_compile(db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	out = open_memstream(&buf, &len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	cil_write_policy_conf(out, db);
	CU_ASSERT_FATAL(fclose(out) == 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(buf);

	for (i = 0; i < sizeof(rules) / sizeof(rules[0]); i++)
		CU_ASSERT_EQUAL(count_str(buf, rules[i]), 1);

	rc = cil_build_policydb(db, &sepol_db);
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	CU_ASSERT_EQUAL(count_validatetrans(&sepol_db->p, "file"), 1);
	CU_ASSERT_EQUAL(count_validatetrans(&sepol_db->p, "dir"), 1);

	/* Writing the image reads it back, which doubled rules would break. */
	rc = sepol_policydb_to_image(NULL, sepol_db, &image, &len);
	CU_ASSERT_EQUAL(rc, 0);

	free(image);
	free(buf);
	sepol_policydb_free(sepol_db);
	cil_db_destroy(&db);
}

static void test_cil_classmap_direct(void)
{
	test_rules_once_per_class("direct.cil", direct);
}

static void test_cil_classmap_named(void)
{
	test_rules_once_per_class("named.cil", named);
}

static void test_cil_classmap_nested(void)
{
	test_rules_once_per_class("nested.cil", nested);
}

int cil_classmap_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_classmap_direct",
				test_cil_classmap_direct)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL ==
	    CU_add_test(suite, "cil_classmap_named", test_cil_classmap_named)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_classmap_nested",
				test_cil_classmap_nested)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
