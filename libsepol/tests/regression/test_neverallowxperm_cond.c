#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/debug.h>
#include <sepol/handle.h>
#include <sepol/policydb/policydb.h>

/*
 * Each entry is compiled to
 *
 *   allow <allow_src> dev_t:chr_file ioctl;
 *   allowxperm <allowx_src> dev_t:chr_file ioctl <xperm>;
 *
 * with the allow rule inside "if (flag) { }" when conditional is set and
 * without the allowxperm rule when allowx_src is NULL, and then checked against
 *
 *   neverallowxperm app_t dev_t:chr_file ioctl 0x5412;
 */
static const struct {
	bool conditional;
	const char *allow_src;
	const char *allowx_src;
	const char *xperm;
	bool violated;
} tests[] = {
	/* control: the unconditional form has always been accepted */
	{ false, "app_t", "app_t", "0x5401", false },
	/* an unconditional allowxperm also restricts a conditional allow */
	{ true, "app_t", "app_t", "0x5401", false },
	/* the same with either rule given on an attribute of app_t */
	{ true, "app_t", "app_a", "0x5401", false },
	{ true, "app_a", "app_t", "0x5401", false },
	/* nothing restricts the conditional allow */
	{ true, "app_t", NULL, NULL, true },
	/* the unconditional allowxperm grants the forbidden ioctl */
	{ true, "app_t", "app_t", "0x5412", true },
};

static void check_rules(size_t idx)
{
	const char *base =
		"(handleunknown deny) (mls false) "
		"(sid kernel) (sidorder (kernel)) "
		"(sensitivity s0) (sensitivityorder (s0)) "
		"(user system_u) (role test_r) (type app_t) (type dev_t) "
		"(typeattribute app_a) (typeattributeset app_a (app_t)) "
		"(expandtypeattribute (app_a) false) "
		"(userrole system_u test_r) "
		"(roletype test_r app_t) (roletype test_r dev_t) "
		"(userlevel system_u (s0)) (userrange system_u ((s0) (s0))) "
		"(sidcontext kernel (system_u test_r app_t ((s0) (s0)))) "
		"(class chr_file (ioctl read)) (classorder (chr_file)) "
		"(allow app_t dev_t (chr_file (read))) "
		"(boolean flag false) ";
	static char source[] = "neverallowxperm-cond.cil";
	const bool conditional = tests[idx].conditional;
	const bool violated = tests[idx].violated;
	char text[2048];
	cil_db_t *db;
	sepol_policydb_t *compiled;
	sepol_handle_t *handle;
	policydb_t *p;
	const type_datum_t *app, *dev;
	const class_datum_t *chr_file;
	const perm_datum_t *ioctl;
	avrule_t rule;
	class_perm_node_t perms;
	av_extended_perms_t xperms;
	size_t used;
	int n, errors;

	n = snprintf(text, sizeof(text),
		     "%s%s(allow %s dev_t (chr_file (ioctl)))%s", base,
		     conditional ? "(booleanif flag (true " : "",
		     tests[idx].allow_src, conditional ? "))" : "");
	assert(n > 0 && (size_t)n < sizeof(text));
	used = n;
	if (tests[idx].allowx_src) {
		n = snprintf(text + used, sizeof(text) - used,
			     "(allowx %s dev_t (ioctl chr_file (%s)))",
			     tests[idx].allowx_src, tests[idx].xperm);
		assert(n > 0 && (size_t)n < sizeof(text) - used);
		used += n;
	}
	cil_db_init(&db);
	assert(cil_add_file(db, source, text, used) == 0);
	assert(cil_compile(db) == 0);
	assert(cil_build_policydb(db, &compiled) == 0);
	p = &compiled->p;

	app = hashtab_search(p->p_types.table, "app_t");
	dev = hashtab_search(p->p_types.table, "dev_t");
	chr_file = hashtab_search(p->p_classes.table, "chr_file");
	assert(app && dev && chr_file);
	ioctl = hashtab_search(chr_file->permissions.table, "ioctl");
	assert(ioctl);

	class_perm_node_init(&perms);
	perms.tclass = chr_file->s.value;
	perms.data = UINT32_C(1) << (ioctl->s.value - 1);
	memset(&xperms, 0, sizeof(xperms));
	xperms.specified = AVRULE_XPERMS_IOCTLFUNCTION;
	xperms.driver = 0x54;
	xperm_set(0x12, xperms.perms);
	avrule_init(&rule);
	rule.specified = AVRULE_XPERMS_NEVERALLOW;
	assert(ebitmap_set_bit(&rule.stypes.types, app->s.value - 1, 1) == 0);
	assert(ebitmap_set_bit(&rule.ttypes.types, dev->s.value - 1, 1) == 0);
	rule.perms = &perms;
	rule.xperms = &xperms;
	rule.source_filename = source;

	/* The reported failures are only counted, not printed. */
	handle = sepol_handle_create();
	assert(handle);
	sepol_msg_set_callback(handle, NULL, NULL);

	errors = report_assertion_failures(handle, p, &rule);
	if ((check_assertion(p, &rule) != 0) != violated ||
	    (errors != 0) != violated) {
		fprintf(stderr, "neverallowxperm cond: rule set %zu: %s\n", idx,
			violated ? "violation not found" : "false violation");
		assert(0);
	}

	sepol_handle_destroy(handle);
	ebitmap_destroy(&rule.stypes.types);
	ebitmap_destroy(&rule.ttypes.types);
	sepol_policydb_free(compiled);
	cil_db_destroy(&db);
}

int main(void)
{
	const size_t count = sizeof(tests) / sizeof(tests[0]);

	for (size_t i = 0; i < count; i++)
		check_rules(i);
	printf("neverallowxperm cond: %zu rule sets passed\n", count);
	return 0;
}
