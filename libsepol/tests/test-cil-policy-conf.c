#include "test-cil-policy-conf.h"

#include "helpers.h"
#include "parse_util.h"

#include <sepol/cil/cil.h>
#include <sepol/debug.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int mls;

int cil_policy_conf_test_init(void)
{
	return 0;
}

int cil_policy_conf_test_cleanup(void)
{
	return 0;
}

/*
 * Every kind of rule that can have a notself or other target, with a type and
 * with an attribute as the source, followed by rules next to the neverallow
 * rules that do not violate them.
 */
static const char notself_other_cil[] =
	"(class file (read write append getattr setattr link ioctl))\n"
	"(class dir (search ioctl))\n"
	"(classorder (file dir))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(mlsconstrain (file (read)) (eq l1 l2))\n"
	"(user sysu)\n"
	"(role sysr)\n"
	"(type kern)\n"
	"(userrole sysu sysr)\n"
	"(roletype sysr kern)\n"
	"(userlevel sysu (s0))\n"
	"(userrange sysu ((s0) (s0)))\n"
	"(sidcontext kernel (sysu sysr kern ((s0) (s0))))\n"
	"(type app_a)\n"
	"(type app_b)\n"
	"(type app_c)\n"
	"(typeattribute apps)\n"
	"(typeattributeset apps (app_a app_b))\n"
	"(typeattribute all_apps)\n"
	"(typeattributeset all_apps (app_a app_b app_c))\n"
	"(boolean b false)\n"
	"(allow apps notself (file (read)))\n"
	"(allow apps other (file (write)))\n"
	"(allow app_c notself (file (append)))\n"
	/* a type has no other types, so this allows nothing */
	"(allow app_c other (file (append)))\n"
	"(auditallow apps other (file (write)))\n"
	"(dontaudit apps notself (file (getattr)))\n"
	"(allowx apps notself (ioctl file (0x10 0x20)))\n"
	"(allowx apps other (ioctl dir (range 0x100 0x1ff)))\n"
	"(booleanif b\n"
	"    (true (allow apps other (file (getattr))))\n"
	"    (false (allow all_apps notself (dir (search)))))\n"
	/* deny turns this into (allow all_apps other (dir (search))) */
	"(allow all_apps all_apps (dir (search)))\n"
	"(deny all_apps self (dir (search)))\n"
	"(neverallow apps notself (file (setattr)))\n"
	"(neverallow apps other (file (link)))\n"
	"(neverallowx apps notself (ioctl file (0x30)))\n"
	"(neverallowx apps other (ioctl dir (0x30)))\n"
	"(allow app_a self (file (setattr link ioctl)))\n"
	"(allow app_a kern (file (link)))\n"
	"(allow app_c app_a (file (setattr link ioctl)))\n"
	"(allow app_a self (dir (ioctl)))\n"
	"(allow app_a kern (dir (ioctl)))\n"
	"(allow app_c app_a (dir (ioctl)))\n";

/*
 * Compile the policy above and the given rule, write the result as policy.conf
 * and read that back like checkpolicy. cil_pdb is the kernel policy built from
 * CIL and conf_pdb the one built from the policy.conf.
 */
static void load_notself_other(const char *rule, sepol_policydb_t **cil_pdb,
			       policydb_t *conf_pdb)
{
	char path[] = "/tmp/test-cil-policy-conf-XXXXXX";
	cil_db_t *db;
	policydb_t conf_mod;
	FILE *out;
	int fd, rc;

	cil_db_init(&db);
	cil_set_mls(db, mls);
	/* The caller checks the neverallow rules of the policy.conf */
	cil_set_disable_neverallow(db, rule != NULL);
	if (cil_add_file(db, "notself-other.cil", notself_other_cil,
			 sizeof(notself_other_cil) - 1))
		CU_FAIL_FATAL("Failed to parse CIL policy");
	if (rule && cil_add_file(db, "rule.cil", rule, strlen(rule)))
		CU_FAIL_FATAL("Failed to parse CIL rule");
	if (cil_compile(db))
		CU_FAIL_FATAL("Failed to compile CIL policy");
	if (cil_build_policydb(db, cil_pdb))
		CU_FAIL_FATAL("Failed to build policy from CIL");

	fd = mkstemp(path);
	CU_ASSERT_FATAL(fd >= 0);
	out = fdopen(fd, "w");
	CU_ASSERT_PTR_NOT_NULL_FATAL(out);
	cil_write_policy_conf(out, db);
	CU_ASSERT_FATAL(fclose(out) == 0);
	cil_db_destroy(&db);

	if (policydb_init(&conf_mod))
		CU_FAIL_FATAL("Failed to initialize policy");
	conf_mod.policy_type = POLICY_BASE;
	conf_mod.mls = mls;
	conf_mod.policyvers = MOD_POLICYDB_VERSION_MAX;
	rc = read_source_policy(&conf_mod, path, "test-cil-policy-conf");
	unlink(path);
	if (rc)
		CU_FAIL_FATAL("Failed to read policy.conf written from CIL");

	if (link_modules(NULL, &conf_mod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (policydb_init(conf_pdb))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &conf_mod, conf_pdb, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	policydb_destroy(&conf_mod);
}

/* Check the neverallow rules of a policy without reporting the violations */
static int check_neverallows(policydb_t *p)
{
	sepol_handle_t *handle;
	int rc;

	if ((handle = sepol_handle_create()) == NULL)
		CU_FAIL_FATAL("Failed to initialize handle");

	sepol_msg_set_callback(handle, NULL, NULL);
	rc = check_assertions(handle, p, p->global->branch_list->avrules);
	sepol_handle_destroy(handle);

	return rc;
}

/*
 * Each rule of table a must be in table b with the same permissions. Type and
 * class values differ between the two policies, the names do not.
 */
static void check_avtab_equal(policydb_t *pa, avtab_t *a, policydb_t *pb,
			      avtab_t *b)
{
	avtab_ptr_t node;
	avtab_key_t key;
	avtab_datum_t *d;
	avtab_extended_perms_t *xa, *xb;
	type_datum_t *src, *tgt;
	class_datum_t *cls;
	const char *name;
	unsigned int i;

	CU_ASSERT_EQUAL(a->nel, b->nel);

	for (i = 0; i < a->nslot; i++) {
		for (node = a->htable[i]; node; node = node->next) {
			key = node->key;
			name = pa->p_type_val_to_name[key.source_type - 1];
			src = hashtab_search(pb->p_types.table, name);
			CU_ASSERT_PTR_NOT_NULL_FATAL(src);
			name = pa->p_type_val_to_name[key.target_type - 1];
			tgt = hashtab_search(pb->p_types.table, name);
			CU_ASSERT_PTR_NOT_NULL_FATAL(tgt);
			name = pa->p_class_val_to_name[key.target_class - 1];
			cls = hashtab_search(pb->p_classes.table, name);
			CU_ASSERT_PTR_NOT_NULL_FATAL(cls);
			key.source_type = src->s.value;
			key.target_type = tgt->s.value;
			key.target_class = cls->s.value;

			d = avtab_search(b, &key);
			CU_ASSERT_PTR_NOT_NULL_FATAL(d);
			if (key.specified & AVTAB_XPERMS) {
				xa = node->datum.xperms;
				xb = d->xperms;
				CU_ASSERT_EQUAL(xa->specified, xb->specified);
				CU_ASSERT_EQUAL(xa->driver, xb->driver);
				CU_ASSERT(!memcmp(xa->perms, xb->perms,
						  sizeof(xa->perms)));
			} else {
				CU_ASSERT_EQUAL(d->data, node->datum.data);
			}
		}
	}
}

/*
 * policy.conf has neither target, so the rules have to be written for the
 * types that they cover and give the same policy as the one built from CIL.
 */
static void test_cil_policy_conf_notself_other(void)
{
	sepol_policydb_t *cil_pdb = NULL;
	policydb_t conf_pdb;

	load_notself_other(NULL, &cil_pdb, &conf_pdb);

	check_avtab_equal(&cil_pdb->p, &cil_pdb->p.te_avtab, &conf_pdb,
			  &conf_pdb.te_avtab);
	check_avtab_equal(&cil_pdb->p, &cil_pdb->p.te_cond_avtab, &conf_pdb,
			  &conf_pdb.te_cond_avtab);
	CU_ASSERT(check_neverallows(&conf_pdb) == 0);

	sepol_policydb_free(cil_pdb);
	policydb_destroy(&conf_pdb);
}

/* The neverallow rules of the policy.conf must cover what those of CIL do */
static void test_cil_policy_conf_neverallow(void)
{
	static const char *const violations[] = {
		/* (neverallow apps notself (file (setattr))) */
		"(allow app_a kern (file (setattr)))",
		"(allow app_b app_a (file (setattr)))",
		/* (neverallow apps other (file (link))) */
		"(allow app_b app_a (file (link)))",
		/* (neverallowx apps notself (ioctl file (0x30))) */
		"(allow app_b app_c (file (ioctl)))"
		"(allowx app_b app_c (ioctl file (0x30)))",
		/* (neverallowx apps other (ioctl dir (0x30))) */
		"(allow app_a app_b (dir (ioctl)))"
		"(allowx app_a app_b (ioctl dir (0x30)))",
	};
	sepol_policydb_t *cil_pdb;
	policydb_t conf_pdb;
	unsigned int i;

	for (i = 0; i < sizeof(violations) / sizeof(*violations); i++) {
		cil_pdb = NULL;
		load_notself_other(violations[i], &cil_pdb, &conf_pdb);

		CU_ASSERT(check_neverallows(&conf_pdb) == -1);

		sepol_policydb_free(cil_pdb);
		policydb_destroy(&conf_pdb);
	}
}

/*
 * The targets of a rule for many types do not fit into a line that checkpolicy
 * reads.
 */
static void test_cil_policy_conf_many_types(void)
{
	enum { TYPES = 1000 };
	static const char type_fmt[] = "(type many_types_%04u)\n";
	sepol_policydb_t *cil_pdb = NULL;
	policydb_t conf_pdb;
	char *types, *p;
	unsigned int i;

	types = p = malloc(TYPES * sizeof(type_fmt) + 1);
	CU_ASSERT_PTR_NOT_NULL_FATAL(types);
	for (i = 0; i < TYPES; i++)
		p += sprintf(p, type_fmt, i);

	load_notself_other(types, &cil_pdb, &conf_pdb);
	free(types);

	CU_ASSERT(cil_pdb->p.te_avtab.nel > 2 * TYPES);
	check_avtab_equal(&cil_pdb->p, &cil_pdb->p.te_avtab, &conf_pdb,
			  &conf_pdb.te_avtab);
	check_avtab_equal(&cil_pdb->p, &cil_pdb->p.te_cond_avtab, &conf_pdb,
			  &conf_pdb.te_cond_avtab);

	sepol_policydb_free(cil_pdb);
	policydb_destroy(&conf_pdb);
}

int cil_policy_conf_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_policy_conf_notself_other",
				test_cil_policy_conf_notself_other)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_conf_neverallow",
				test_cil_policy_conf_neverallow)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "cil_policy_conf_many_types",
				test_cil_policy_conf_many_types)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
