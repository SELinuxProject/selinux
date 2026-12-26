#include "test-cil-template.h"

#include "helpers.h"

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/hashtab.h>

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

extern int mls;

static const char base[] = "(class file (read))\n"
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
			   "(type t)\n"
			   "(roletype r t)\n"
			   "(sidcontext kernel (u r t ((s0) (s0))))\n"
			   "(allow t self (file (read)))\n";

/* How a template is opened and the statement that expands it at the root. */
struct tmpl {
	const char *start;
	const char *use;
};

static const struct tmpl macro = { "(macro m ()", "(call m)" };
static const struct tmpl abstract = { "(block a (blockabstract a)",
				      "(blockinherit a)" };

/* A declaration, its order statement and the message when that is missing. */
struct decl {
	const char *decl;
	const char *order;
	const char *error;
};

static const struct decl class = { "(class x (p))", "(classorder (file x))",
				   "Class x not in classorder statement" };
static const struct decl sid = { "(sid x)", "(sidorder (kernel x))",
				 "SID x not in sidorder statement" };
static const struct decl cat = { "(category x)", "(categoryorder (c0 x))",
				 "Category x not in categoryorder statement" };
static const struct decl sens = {
	"(sensitivity x)", "(sensitivityorder (s0 x))",
	"Sensitivity x not in sensitivityorder statement"
};

/* Common permissions get the low bits: a b are 0x01 0x02, c d e follow. */
static const char class_and_common[] = "(class x (c d e))\n"
				       "(classorder (file x))\n"
				       "(common y (a b))\n"
				       "(classcommon x y)\n";

static const char *expected_error;
static bool found_error;

static void log_handler(__attribute__((unused)) int lvl, const char *msg)
{
	if (!expected_error)
		fprintf(stderr, "%s", msg);
	else if (strstr(msg, expected_error))
		found_error = true;
}

int cil_template_test_init(void)
{
	cil_set_log_handler(log_handler);
	return 0;
}

int cil_template_test_cleanup(void)
{
	return 0;
}

/*
 * Compile a policy whose template holds decl and stmt, and expand the
 * template if use is set. With error set the build must fail and log that
 * text, otherwise it must succeed. Returns what t may do to itself in
 * class x, or 0 if there is no such class or rule.
 */
static uint32_t build(const struct tmpl *tmpl, bool use, const char *decl,
		      const char *stmt, const char *error)
{
	cil_db_t *db = NULL;
	sepol_policydb_t *sepol_db = NULL;
	const type_datum_t *type;
	const class_datum_t *tclass;
	const avtab_datum_t *avdatum;
	avtab_key_t avkey;
	uint32_t allowed = 0;
	char cil[512];
	int rc;

	rc = snprintf(cil, sizeof(cil), "%s\n%s\n%s)\n%s\n", tmpl->start, decl,
		      stmt, use ? tmpl->use : "");
	CU_ASSERT_FATAL(rc > 0 && (size_t)rc < sizeof(cil));

	cil_db_init(&db);
	cil_set_mls(db, mls);

	rc = cil_add_file(db, "base.cil", base, strlen(base));
	CU_ASSERT_FATAL(rc == SEPOL_OK);
	rc = cil_add_file(db, "test.cil", cil, strlen(cil));
	CU_ASSERT_FATAL(rc == SEPOL_OK);

	expected_error = error;
	found_error = false;
	rc = cil_compile(db);
	if (rc == SEPOL_OK)
		rc = cil_build_policydb(db, &sepol_db);
	expected_error = NULL;

	if (error) {
		CU_ASSERT(rc != SEPOL_OK);
		CU_ASSERT(found_error);
	} else {
		CU_ASSERT(rc == SEPOL_OK);
	}

	if (rc == SEPOL_OK) {
		type = hashtab_search(sepol_db->p.p_types.table, "t");
		CU_ASSERT_PTR_NOT_NULL_FATAL(type);
		tclass = hashtab_search(sepol_db->p.p_classes.table, "x");
		if (tclass) {
			avkey.source_type = type->s.value;
			avkey.target_type = type->s.value;
			avkey.target_class = tclass->s.value;
			avkey.specified = AVTAB_ALLOWED;
			avdatum = avtab_search(&sepol_db->p.te_avtab, &avkey);
			if (avdatum)
				allowed = avdatum->data;
		}
		sepol_policydb_free(sepol_db);
	}

	cil_db_destroy(&db);

	return allowed;
}

/*
 * What is declared in a template does not belong to the policy. Only the
 * copy made when the template is expanded needs an order statement, and
 * without one it is still refused.
 */
static void test_order(const struct tmpl *tmpl, const struct decl *d)
{
	build(tmpl, false, d->decl, d->order, NULL);
	build(tmpl, false, d->decl, "", NULL);
	build(tmpl, true, d->decl, d->order, NULL);
	build(tmpl, true, d->decl, "", d->error);
}

static void test_cil_template_order_macro(void)
{
	test_order(&macro, &class);
	test_order(&macro, &sid);
	test_order(&macro, &cat);
	test_order(&macro, &sens);
}

/* A block may not hold a category or a sensitivity, so none are tried. */
static void test_cil_template_order_abstract(void)
{
	test_order(&abstract, &class);
	test_order(&abstract, &sid);
}

static void test_allowed(const struct tmpl *tmpl, const char *stmt,
			 uint32_t expected)
{
	CU_ASSERT_EQUAL(build(tmpl, true, class_and_common, stmt, NULL),
			expected);
}

/*
 * A permission expression is evaluated from the permission count of its
 * class, common or classmap and from the value of each permission. The
 * copies of a template have to carry both, or the result is wrong.
 */
static void test_perms(const struct tmpl *tmpl)
{
	test_allowed(tmpl, "(allow t self (x (a d)))", 0x09);
	test_allowed(tmpl, "(allow t self (x (all)))", 0x1f);
	test_allowed(tmpl, "(allow t self (x (not (b d))))", 0x15);
	test_allowed(tmpl, "(allow t self (x (and (a c d) (b d e))))", 0x08);
	test_allowed(tmpl, "(allow t self (x (xor (a e) (b e))))", 0x03);
	test_allowed(tmpl,
		     "(allow t self (x (all)))\n"
		     "(deny t self (x (not (a e))))",
		     0x11);
	test_allowed(tmpl,
		     "(classmap z (f g h))\n"
		     "(classmapping z f (x (a)))\n"
		     "(classmapping z g (x (c)))\n"
		     "(classmapping z h (x (e)))\n"
		     "(allow t self (z (not (f))))",
		     0x14);

	build(tmpl, true, class_and_common,
	      "(allow t self (x (e)))\n"
	      "(neverallow t self (x (not (a b c))))",
	      "neverallow check failed");

	build(tmpl, true,
	      "(class x (a b c d e f g h i j k l m n o p q))\n"
	      "(classorder (file x))\n"
	      "(common y (A B C D E F G H I J K L M N O P))",
	      "(classcommon x y)", "Too many permissions in class 'x'");
}

static void test_cil_template_perms_macro(void)
{
	test_perms(&macro);
}

static void test_cil_template_perms_abstract(void)
{
	test_perms(&abstract);
}

int cil_template_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_template_order_macro",
				test_cil_template_order_macro)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_template_order_abstract",
				test_cil_template_order_abstract)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_template_perms_macro",
				test_cil_template_perms_macro)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_template_perms_abstract",
				test_cil_template_perms_abstract)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
