#include "test-cil-genfscon.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>
#include <sepol/policydb.h>
#include <sepol/policydb/policydb.h>

#include <stdlib.h>
#include <string.h>

extern int mls;

#define PROC_T "(USER ROLE proc_t ((SENS) (SENS)))"
#define SYSCTL_T "(USER ROLE sysctl_t ((SENS) (SENS)))"

static const char base_policy[] = "(class file (read))\n"
				  "(class dir (search))\n"
				  "(classorder (file dir))\n"
				  "(sid SID)\n"
				  "(sidorder (SID))\n"
				  "(user USER)\n"
				  "(role ROLE)\n"
				  "(type proc_t)\n"
				  "(type sysctl_t)\n"
				  "(category CAT)\n"
				  "(categoryorder (CAT))\n"
				  "(sensitivity SENS)\n"
				  "(sensitivityorder (SENS))\n"
				  "(sensitivitycategory SENS (CAT))\n"
				  "(allow proc_t self (file (read)))\n"
				  "(roletype ROLE proc_t)\n"
				  "(roletype ROLE sysctl_t)\n"
				  "(userrole USER ROLE)\n"
				  "(userlevel USER (SENS))\n"
				  "(userrange USER ((SENS) (SENS (CAT))))\n"
				  "(sidcontext SID " PROC_T ")\n"
				  "(genfscon proc / " PROC_T ")\n";

/* Where the rules listed for a conflict are, one "file:line" per line */
static char conflict_log[256];

/*
 * Rules that are expected not to compile log an error. Keep only the
 * positions of the rules listed for a conflict.
 */
static void log_handler(__attribute__((unused)) int lvl, const char *msg)
{
	if (strncmp(msg, "  at ", 5) == 0)
		strncat(conflict_log, msg + 5,
			sizeof(conflict_log) - strlen(conflict_log) - 1);
}

int cil_genfscon_test_init(void)
{
	cil_set_log_handler(log_handler);
	return 0;
}

int cil_genfscon_test_cleanup(void)
{
	return 0;
}

/*
 * Compile the base policy with the given genfscon rules and check that the
 * kernel policy can be written and read back: genfs_read() refuses entries
 * that overlap. Returns NULL if the rules do not compile.
 */
static sepol_policydb_t *compile_genfscon(const char *rules, int multiple_decls)
{
	sepol_policydb_t *pdb = NULL;
	cil_db_t *db = NULL;
	void *data = NULL;
	size_t len = 0;
	int rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);
	cil_set_multiple_decls(db, multiple_decls);

	rc = cil_add_file(db, "base.cil", base_policy, strlen(base_policy));
	CU_ASSERT_EQUAL_FATAL(rc, SEPOL_OK);
	rc = cil_add_file(db, "genfscon.cil", rules, strlen(rules));
	CU_ASSERT_EQUAL_FATAL(rc, SEPOL_OK);

	rc = cil_compile(db);
	if (rc == SEPOL_OK) {
		rc = cil_build_policydb(db, &pdb);
		CU_ASSERT_EQUAL_FATAL(rc, SEPOL_OK);
		rc = policydb_to_image(NULL, &pdb->p, &data, &len);
		CU_ASSERT_EQUAL(rc, 0);
		free(data);
	}
	cil_db_destroy(&db);

	return pdb;
}

/* Number of proc entries besides the one for "/" */
static unsigned int genfs_count(const sepol_policydb_t *pdb)
{
	const genfs_t *genfs = pdb->p.genfs;
	const ocontext_t *c;
	unsigned int count = 0;

	CU_ASSERT_PTR_NOT_NULL_FATAL(genfs);
	CU_ASSERT_STRING_EQUAL(genfs->fstype, "proc");
	CU_ASSERT_PTR_NULL(genfs->next);

	for (c = genfs->head; c; c = c->next) {
		if (strcmp(c->u.name, "/") != 0)
			count++;
	}

	return count;
}

/* Type of the proc entry for the path and class, NULL for no class */
static const char *genfs_type(const sepol_policydb_t *pdb, const char *path,
			      const char *class)
{
	const policydb_t *p = &pdb->p;
	const ocontext_t *c;
	const char *name;

	for (c = p->genfs->head; c; c = c->next) {
		if (strcmp(c->u.name, path) != 0)
			continue;
		if (c->v.sclass == 0) {
			if (class == NULL)
				break;
			continue;
		}
		name = p->p_class_val_to_name[c->v.sclass - 1];
		if (class != NULL && strcmp(name, class) == 0)
			break;
	}

	return c ? p->p_type_val_to_name[c->context[0].type - 1] : "";
}

static void check_file_types(const char *rules, const char *dir_type)
{
	sepol_policydb_t *pdb;
	int multiple_decls;

	for (multiple_decls = 0; multiple_decls < 2; multiple_decls++) {
		pdb = compile_genfscon(rules, multiple_decls);
		CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
		CU_ASSERT_EQUAL(genfs_count(pdb), 2);
		CU_ASSERT_STRING_EQUAL(genfs_type(pdb, "/sys", "file"),
				       "sysctl_t");
		CU_ASSERT_STRING_EQUAL(genfs_type(pdb, "/sys", "dir"),
				       dir_type);
		sepol_policydb_free(pdb);
	}
}

/*
 * Rules for the same path with different file types are distinct, whether
 * or not their contexts are equal.
 */
static void test_cil_genfscon_file_types(void)
{
	static const char same[] = "(genfscon proc /sys file " SYSCTL_T ")\n"
				   "(genfscon proc /sys dir " SYSCTL_T ")\n";
	static const char differ[] = "(genfscon proc /sys dir " PROC_T ")\n"
				     "(genfscon proc /sys file " SYSCTL_T ")\n";

	check_file_types(same, "sysctl_t");
	check_file_types(differ, "proc_t");
}

/*
 * A rule keeps its file type where it is copied: in a macro that is called,
 * a block that is inherited, an in-statement and a tunableif.
 */
static void test_cil_genfscon_copied(void)
{
	static const char *const rules[] = {
		"(macro m () (genfscon proc /sys dir " SYSCTL_T "))\n"
		"(call m)\n",
		"(block b (blockabstract b)\n"
		" (genfscon proc /sys dir " SYSCTL_T "))\n"
		"(block c (blockinherit b))\n",
		"(block b)\n"
		"(in b (genfscon proc /sys dir " SYSCTL_T "))\n",
		"(tunable t true)\n"
		"(tunableif t (true (genfscon proc /sys dir " SYSCTL_T ")))\n",
	};
	sepol_policydb_t *pdb;
	size_t i;

	for (i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
		pdb = compile_genfscon(rules[i], 0);
		CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
		CU_ASSERT_EQUAL(genfs_count(pdb), 1);
		CU_ASSERT_STRING_EQUAL(genfs_type(pdb, "/sys", "dir"),
				       "sysctl_t");
		CU_ASSERT_STRING_EQUAL(genfs_type(pdb, "/sys", NULL), "");
		sepol_policydb_free(pdb);
	}
}

/*
 * Rules for the same path and file type are duplicates: reduced to one with
 * multiple declarations allowed and equal contexts, a conflict otherwise.
 */
static void test_cil_genfscon_same_file_type(void)
{
	static const char same[] = "(genfscon proc /sys file " SYSCTL_T ")\n"
				   "(genfscon proc /sys dir " SYSCTL_T ")\n"
				   "(genfscon proc /sys file " SYSCTL_T ")\n";
	static const char differ[] = "(genfscon proc /sys file " SYSCTL_T ")\n"
				     "(genfscon proc /sys dir " SYSCTL_T ")\n"
				     "(genfscon proc /sys file " PROC_T ")\n";
	sepol_policydb_t *pdb;

	CU_ASSERT_PTR_NULL(compile_genfscon(same, 0));
	CU_ASSERT_PTR_NULL(compile_genfscon(differ, 0));
	CU_ASSERT_PTR_NULL(compile_genfscon(differ, 1));

	pdb = compile_genfscon(same, 1);
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	CU_ASSERT_EQUAL(genfs_count(pdb), 2);
	CU_ASSERT_STRING_EQUAL(genfs_type(pdb, "/sys", "file"), "sysctl_t");
	CU_ASSERT_STRING_EQUAL(genfs_type(pdb, "/sys", "dir"), "sysctl_t");
	sepol_policydb_free(pdb);
}

/*
 * A rule without a file type covers every file type of its path. A rule
 * with a file type for that path is redundant with multiple declarations
 * allowed and equal contexts, a conflict otherwise. The rule without a file
 * type is the one to keep.
 */
static void test_cil_genfscon_any_file_type(void)
{
	static const char same[] = "(genfscon proc /sys dir " SYSCTL_T ")\n"
				   "(genfscon proc /sys any " SYSCTL_T ")\n"
				   "(genfscon proc /sys file " SYSCTL_T ")\n"
				   "(genfscon proc /sys/fs dir " SYSCTL_T ")\n";
	static const char differ[] = "(genfscon proc /sys " SYSCTL_T ")\n"
				     "(genfscon proc /sys dir " PROC_T ")\n";
	sepol_policydb_t *pdb;

	CU_ASSERT_PTR_NULL(compile_genfscon(same, 0));
	CU_ASSERT_PTR_NULL(compile_genfscon(differ, 0));
	CU_ASSERT_PTR_NULL(compile_genfscon(differ, 1));

	pdb = compile_genfscon(same, 1);
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	CU_ASSERT_EQUAL(genfs_count(pdb), 2);
	CU_ASSERT_STRING_EQUAL(genfs_type(pdb, "/sys", NULL), "sysctl_t");
	CU_ASSERT_STRING_EQUAL(genfs_type(pdb, "/sys/fs", "dir"), "sysctl_t");
	sepol_policydb_free(pdb);
}

/*
 * A conflict lists each of its rules once, the rule without a file type
 * first, if warnings are logged.
 */
static void test_cil_genfscon_conflict_report(void)
{
	static const char rules[] = "(genfscon proc /sys dir " PROC_T ")\n"
				    "(genfscon proc /sys " SYSCTL_T ")\n"
				    "(genfscon proc /sys file " PROC_T ")\n"
				    "(genfscon proc /sys/fs file " PROC_T ")\n";

	conflict_log[0] = '\0';
	cil_set_log_level(CIL_WARN);
	CU_ASSERT_PTR_NULL(compile_genfscon(rules, 1));
	cil_set_log_level(CIL_ERR);
	CU_ASSERT_STRING_EQUAL(conflict_log, "genfscon.cil:2\n"
					     "genfscon.cil:3\n"
					     "genfscon.cil:1\n");
}

/* The proc entries of the policy in their order, separated by spaces */
static void genfs_names(const sepol_policydb_t *pdb, char *names, size_t size)
{
	const ocontext_t *c;

	names[0] = '\0';
	for (c = pdb->p.genfs->head; c; c = c->next) {
		if (strcmp(c->u.name, "/") == 0 || strcmp(c->u.name, "/*") == 0)
			continue;
		if (names[0])
			strncat(names, " ", size - strlen(names) - 1);
		strncat(names, c->u.name, size - strlen(names) - 1);
	}
}

/*
 * With genfs_seclabel_wildcard the first of the patterns of one length that
 * matches a path gives the label: a pattern is stored before the patterns
 * of its length that match all that it matches and more, in whatever order
 * the rules are written.
 */
static void test_cil_genfscon_wildcard_order(void)
{
	static const struct {
		const char *paths[4];
		const char *order;
	} cases[] = {
		{ { "/usb/xhci", "/usb/?hci" }, "/usb/xhci* /usb/?hci*" },
		{ { "/a/b?", "/a/bc" }, "/a/bc* /a/b?*" },
		{ { "/a/?*", "/a/b?", "/a/bc", "/a/**" },
		  "/a/bc* /a/b?* /a/?** /a/***" },
		/* the '*' that is added counts: "/ab" is within "/a*" */
		{ { "/a*", "/ab" }, "/ab* /a**" },
		{ { "/a*b", "/ab*", "/abb" }, "/abb* /ab** /a*b*" },
		{ { "/?b?d", "/ab?d", "/abcd", "/a??d" },
		  "/abcd* /ab?d* /?b?d* /a??d*" },
		/* other lengths are not compared: the longest is tried first */
		{ { "/usb/?hci/", "/usb/xhci" }, "/usb/?hci/* /usb/xhci*" },
	};
	char rules[512], names[128];
	sepol_policydb_t *pdb;
	size_t i, j, n, first;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		for (n = 0; n < 4 && cases[i].paths[n]; n++)
			;
		/* every rule comes first once */
		for (first = 0; first < n; first++) {
			strcpy(rules, "(policycap genfs_seclabel_wildcard)\n");
			for (j = 0; j < n; j++) {
				snprintf(rules + strlen(rules),
					 sizeof(rules) - strlen(rules),
					 "(genfscon proc \"%s\" " SYSCTL_T
					 ")\n",
					 cases[i].paths[(first + j) % n]);
			}
			pdb = compile_genfscon(rules, 0);
			CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
			genfs_names(pdb, names, sizeof(names));
			CU_ASSERT_STRING_EQUAL(names, cases[i].order);
			sepol_policydb_free(pdb);
		}
	}

	/* Without the capability the paths are no patterns: as before */
	pdb = compile_genfscon("(genfscon proc \"/usb/xhci\" " SYSCTL_T ")\n"
			       "(genfscon proc \"/usb/?hci\" " SYSCTL_T ")\n",
			       0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(pdb);
	genfs_names(pdb, names, sizeof(names));
	CU_ASSERT_STRING_EQUAL(names, "/usb/?hci /usb/xhci");
	sepol_policydb_free(pdb);
}

int cil_genfscon_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_genfscon_file_types",
				test_cil_genfscon_file_types)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_genfscon_copied",
				test_cil_genfscon_copied)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_genfscon_same_file_type",
				test_cil_genfscon_same_file_type)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_genfscon_any_file_type",
				test_cil_genfscon_any_file_type)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_genfscon_wildcard_order",
				test_cil_genfscon_wildcard_order)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_genfscon_conflict_report",
				test_cil_genfscon_conflict_report)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
