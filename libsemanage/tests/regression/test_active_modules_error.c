/* SPDX-License-Identifier: CC0-1.0 */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "handle.h"
#include "modules.h"
#include "policy.h"
#include "semanage_store.h"

/* Fail the fail_at'th allocation made while armed. */
static bool armed;
static unsigned allocations, fail_at, failures;
static bool realloc_failed;

static bool fail(void)
{
	if (!armed || ++allocations != fail_at)
		return false;
	failures++;
	errno = ENOMEM;
	return true;
}

void *__real_malloc(size_t size);
void *__wrap_malloc(size_t size);
void *__wrap_malloc(size_t size)
{
	return fail() ? NULL : __real_malloc(size);
}

void *__real_calloc(size_t nmemb, size_t size);
void *__wrap_calloc(size_t nmemb, size_t size);
void *__wrap_calloc(size_t nmemb, size_t size)
{
	return fail() ? NULL : __real_calloc(nmemb, size);
}

void *__real_realloc(void *ptr, size_t size);
void *__wrap_realloc(void *ptr, size_t size);
void *__wrap_realloc(void *ptr, size_t size)
{
	if (fail()) {
		realloc_failed = true;
		return NULL;
	}
	return __real_realloc(ptr, size);
}

char *__real_strdup(const char *s);
char *__wrap_strdup(const char *s);
char *__wrap_strdup(const char *s)
{
	return fail() ? NULL : __real_strdup(s);
}

static const struct {
	uint16_t priority;
	const char *name;
	int enabled;
} store[] = {
	{ 400, "gamma", 1 }, { 400, "beta", 0 },  { 400, "alpha", 1 },
	{ 100, "gamma", 1 }, { 100, "delta", 1 },
};
#define STORE_LEN ((int)(sizeof(store) / sizeof(store[0])))

static bool list_all_error;

/* Stands in for the module store; its own allocations never fail. */
static int list_all(semanage_handle_t *sh, semanage_module_info_t **modinfos,
		    int *modinfos_len)
{
	bool was_armed = armed;
	semanage_module_info_t *all;
	int i;

	(void)sh;
	if (list_all_error)
		return -1;
	armed = false;
	all = calloc(STORE_LEN, sizeof(*all));
	assert(all);
	for (i = 0; i < STORE_LEN; i++) {
		all[i].priority = store[i].priority;
		all[i].name = strdup(store[i].name);
		all[i].lang_ext = strdup("cil");
		all[i].enabled = store[i].enabled;
		assert(all[i].name && all[i].lang_ext);
	}
	armed = was_armed;
	*modinfos = all;
	*modinfos_len = STORE_LEN;
	return 0;
}

static const struct semanage_policy_table funcs = { .list_all = list_all };

int main(void)
{
	semanage_handle_t sh = { .funcs = &funcs, .is_connected = 1 };
	semanage_module_info_t *modinfo = NULL;
	int num_modules = 0, ret, i;
	unsigned cases = 0;

	/* The store cannot be listed. */
	list_all_error = true;
	assert(semanage_get_active_modules(&sh, &modinfo, &num_modules) == -1);
	assert(modinfo == NULL && num_modules == 0);
	list_all_error = false;
	cases++;

	/* Each allocation of the function fails in turn, then none does. */
	for (fail_at = 1;; fail_at++) {
		allocations = failures = 0;
		armed = true;
		ret = semanage_get_active_modules(&sh, &modinfo, &num_modules);
		armed = false;
		cases++;
		if (!failures)
			break;
		/* Nothing is left for the caller to free a second time. */
		assert(ret == -1);
		assert(modinfo == NULL && num_modules == 0);
	}
	assert(fail_at > 1 && realloc_failed);

	/* Highest priority, enabled modules, sorted by name. */
	assert(ret == 0);
	assert(num_modules == 3);
	assert(!strcmp(modinfo[0].name, "alpha") && modinfo[0].priority == 400);
	assert(!strcmp(modinfo[1].name, "delta") && modinfo[1].priority == 100);
	assert(!strcmp(modinfo[2].name, "gamma") && modinfo[2].priority == 400);
	for (i = 0; i < num_modules; i++)
		semanage_module_info_destroy(&sh, &modinfo[i]);
	free(modinfo);

	printf("Active module list errors: %u cases passed.\n", cases);
	return 0;
}
