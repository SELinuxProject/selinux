#include "test-neverallow-cond-attr.h"

#include "helpers.h"

#include <sepol/debug.h>
#include <sepol/policydb/link.h>
#include <sepol/policydb/expand.h>

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

extern int mls;

#define ARRAY_SIZE(a) (sizeof(a) / sizeof(*a))

static char last_msg[512];

__attribute__((format(printf, 3, 4))) static void
msg_handler(void *varg __attribute__((unused)),
	    sepol_handle_t *handle __attribute__((unused)), const char *fmt,
	    ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(last_msg, sizeof(last_msg), fmt, ap);
	va_end(ap);
}

static const avrule_t *find_neverallow(const policydb_t *p, const char *source)
{
	const type_datum_t *type = hashtab_search(p->p_types.table, source);
	const avrule_t *rule;

	CU_ASSERT_PTR_NOT_NULL_FATAL(type);

	for (rule = p->global->branch_list->avrules; rule; rule = rule->next) {
		if (ebitmap_get_bit(&rule->stypes.types, type->s.value - 1))
			break;
	}

	return rule;
}

/*
 * Within one conditional, the rules for a source and target type may name
 * the types themselves or any attribute the types belong to.
 */
void test_neverallow_cond_attr(void)
{
	policydb_t basemod, base_expanded;
	sepol_handle_t *handle;
	static const struct {
		const char *source;
		const char *violation;
	} tests[] = {
		{ "test1_t", NULL },
		{ "test2_t", NULL },
		{ "test3_t", NULL },
		{ "test4_t", NULL },
		{ "test5_t", "allowxperm test5_a dev_a:file ioctl { 0x1 };" },
		{ "test6_t", "allowxperm test6_a dev_a:file ioctl { 0x2 };" },
		{ "test7_t", "allow test7_t dev_t:file { ioctl };" },
		{ "test8_t", "allow test8_t dev_t:file { ioctl };" },
		{ "test9_t", "allow test9_t dev_t:file { ioctl };" },
	};

	if (policydb_init(&base_expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (test_load_policy(&basemod, POLICY_BASE, mls, "test-neverallow",
			     "policy_cond_attr.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (expand_module(NULL, &basemod, &base_expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	if ((handle = sepol_handle_create()) == NULL)
		CU_FAIL_FATAL("Failed to initialize handle");

	sepol_msg_set_callback(handle, msg_handler, NULL);

	for (size_t i = 0; i < ARRAY_SIZE(tests); i++) {
		const avrule_t *rule =
			find_neverallow(&base_expanded, tests[i].source);
		const int expected = tests[i].violation ? 1 : 0;

		CU_ASSERT_PTR_NOT_NULL_FATAL(rule);
		CU_ASSERT_EQUAL(check_assertion(&base_expanded, rule),
				expected);
		CU_ASSERT_EQUAL(report_assertion_failures(handle,
							  &base_expanded, rule),
				expected);
		if (tests[i].violation)
			CU_ASSERT_PTR_NOT_NULL(
				strstr(last_msg, tests[i].violation));
	}

	sepol_handle_destroy(handle);
	policydb_destroy(&basemod);
	policydb_destroy(&base_expanded);
}
