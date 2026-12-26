#include "test-bounds.h"

#include "helpers.h"

#include <sepol/policydb/expand.h>
#include <sepol/policydb/hierarchy.h>
#include <sepol/policydb/link.h>

#include <sepol/debug.h>
#include <sepol/handle.h>

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

extern int mls;

int bounds_test_init(void)
{
	return 0;
}

int bounds_test_cleanup(void)
{
	return 0;
}

#define ARRAY_SIZE(a) (sizeof(a) / sizeof(*a))

/*
 * The rule of a bounded type that exceeds those of its parent, if any. With
 * xperms, only its extended permissions do: that is a warning.
 */
struct bounds_test {
	const char *child;
	const char *target;
	const char *perm;
	bool xperms;
};

/* the warnings of the check */
static char warnings[1024];
static unsigned int num_warnings, num_others;

__attribute__((format(printf, 3, 4))) static void
note_message(void *varg __attribute__((unused)), sepol_handle_t *handle,
	     const char *fmt, ...)
{
	size_t len = strlen(warnings);
	va_list ap;

	if (sepol_msg_get_level(handle) != SEPOL_MSG_WARN) {
		num_others++;
		return;
	}
	num_warnings++;
	va_start(ap, fmt);
	vsnprintf(warnings + len, sizeof(warnings) - len, fmt, ap);
	va_end(ap);
	len = strlen(warnings);
	snprintf(warnings + len, sizeof(warnings) - len, "\n");
}

/* One warning for the child, with one rule: that of the test. */
static bool check_warning(const struct bounds_test *test)
{
	char start[128], end[64];
	const char *rule;

	if (!test->xperms)
		return num_warnings == 0;

	snprintf(start, sizeof(start), "    %s %s : ", test->child,
		 test->target);
	snprintf(end, sizeof(end), " { %s }\n", test->perm);
	rule = strstr(warnings, start);

	return num_warnings == 2 && strstr(warnings, test->child) < rule &&
	       rule && strstr(rule, end) &&
	       strstr(rule, end) + strlen(end) == warnings + strlen(warnings);
}

static bool check_bad(const policydb_t *p, const struct bounds_test *test,
		      const type_datum_t *child, const struct avtab_node *bad)
{
	const type_datum_t *target;
	const class_datum_t *class;
	const perm_datum_t *perm;

	if (!test->target || test->xperms)
		return !bad;

	if (!bad || bad->next)
		return false;

	target = hashtab_search(p->p_types.table, test->target);
	class = p->class_val_to_struct[bad->key.target_class - 1];
	perm = hashtab_search(class->permissions.table, test->perm);

	return target && perm && bad->key.source_type == child->s.value &&
	       bad->key.target_type == target->s.value &&
	       bad->datum.data == UINT32_C(1) << (perm->s.value - 1);
}

/*
 * A bounded type that is allowed an extended permission that its parent is
 * not allowed is warned of. It is not an error as for a permission: the
 * kernel does not hold extended permissions to the bounds.
 */
static void test_bounds_xperms(void)
{
	policydb_t basemod, base_expanded;
	sepol_handle_t *handle;
	unsigned int i;
	static const struct bounds_test tests[] = {
		{ "test1_c_t", "test1_t", "read", false },
		{ "test2_c_t", "test2_t", "ioctl", true },
		{ "test3_c_t", NULL, NULL, false },
		{ "test4_c_t", "test4_t", "ioctl", true },
		{ "test5_c_t", NULL, NULL, false },
		{ "test6_c_t", NULL, NULL, false },
		{ "test7_c_t", "test7_t", "ioctl", true },
		{ "test8_c_t", NULL, NULL, false },
		{ "test9_c_t", "test9_t", "nlmsg", true },
		{ "test10_c_t", NULL, NULL, false },
		{ "test11_c_t", "test11_1_t", "ioctl", true },
		{ "test12_c_t", NULL, NULL, false },
		{ "test13_c_t", "test13_child_t", "ioctl", true },
		{ "test14_c_t", NULL, NULL, false },
		{ "test15_c_t", "test15_t", "ioctl", true },
		{ "test16_c_t", "test16_t", "ioctl", true },
		{ "test17_c_t", NULL, NULL, false },
		{ "test18_c_t", "test18_t", "ioctl", true },
		{ "test19_c_t", NULL, NULL, false },
		{ "test20_c_t", "test20_t", "ioctl", true },
		{ "test21_c_t", NULL, NULL, false },
		{ "test22_c_t", "test22_t", "ioctl", true },
		{ "test23_c_t", NULL, NULL, false },
	};

	handle = sepol_handle_create();
	CU_ASSERT_PTR_NOT_NULL_FATAL(handle);
	sepol_msg_set_callback(handle, note_message, NULL);

	if (policydb_init(&base_expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (test_load_policy(&basemod, POLICY_BASE, mls, "test-bounds",
			     "policy.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (expand_module(NULL, &basemod, &base_expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	for (i = 0; i < ARRAY_SIZE(tests); i++) {
		const type_datum_t *child;
		avtab_ptr_t bad = NULL;
		int numbad = 0;

		child = hashtab_search(base_expanded.p_types.table,
				       tests[i].child);
		CU_ASSERT_PTR_NOT_NULL_FATAL(child);
		CU_ASSERT_FATAL(child->bounds != 0);

		warnings[0] = '\0';
		num_warnings = num_others = 0;
		if (bounds_check_type(handle, &base_expanded, child->s.value,
				      child->bounds, &bad, &numbad))
			CU_FAIL_FATAL("Failed to check type bounds");

		CU_ASSERT_EQUAL(numbad,
				tests[i].target && !tests[i].xperms ? 1 : 0);
		CU_ASSERT_EQUAL(num_others, 0);
		if (!check_bad(&base_expanded, &tests[i], child, bad)) {
			CU_FAIL("bad rules differ from expected");
			fprintf(stderr, "\n<%s: %d bad rule(s)>\n",
				tests[i].child, numbad);
		}
		if (!check_warning(&tests[i])) {
			CU_FAIL("warnings differ from expected");
			fprintf(stderr, "\n<%s: %u line(s) of warnings>\n%s",
				tests[i].child, num_warnings, warnings);
		}

		bounds_destroy_bad(bad);
	}

	policydb_destroy(&basemod);
	policydb_destroy(&base_expanded);
	sepol_handle_destroy(handle);
}

int bounds_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "bounds_xperms", test_bounds_xperms)) {
		CU_cleanup_registry();
		return CU_get_error();
	}

	return 0;
}
