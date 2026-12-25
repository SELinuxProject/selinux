/* SPDX-License-Identifier: CC0-1.0 */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sepol/boolean_record.h>

typedef sepol_bool_t semanage_bool_t;
typedef sepol_bool_key_t semanage_bool_key_t;
#define _SEMANAGE_BOOL_DEFINED_

typedef semanage_bool_t record_t;
typedef semanage_bool_key_t record_key_t;
#define DBASE_RECORD_DEFINED

struct dbase_activedb;
typedef struct dbase_activedb dbase_t;
#define DBASE_DEFINED

#include "boolean_internal.h"
#include "database_activedb.h"
#include "debug.h"
#include "handle.h"
#include "policy.h"

/* The active booleans, standing in for the kernel */
static struct {
	const char *name;
	int value;
} kernel[] = { { "first", 0 }, { "second", 1 } };
#define KERNEL_COUNT (sizeof(kernel) / sizeof(kernel[0]))
static unsigned writes;

static int *active_value(const char *name)
{
	for (size_t i = 0; i < KERNEL_COUNT; i++) {
		if (!strcmp(kernel[i].name, name))
			return &kernel[i].value;
	}
	return NULL;
}

static semanage_bool_t *create(semanage_handle_t *sh, const char *name,
			       int value)
{
	semanage_bool_t *boolean = NULL;
	assert(sepol_bool_create(sh->sepolh, &boolean) == 0);
	assert(sepol_bool_set_name(sh->sepolh, boolean, name) == 0);
	sepol_bool_set_value(boolean, value);
	return boolean;
}

static int read_list(semanage_handle_t *sh, semanage_bool_t ***booleans,
		     unsigned int *count)
{
	semanage_bool_t **list = calloc(KERNEL_COUNT, sizeof(*list));
	assert(list);
	for (size_t i = 0; i < KERNEL_COUNT; i++)
		list[i] = create(sh, kernel[i].name, kernel[i].value);
	*booleans = list;
	*count = KERNEL_COUNT;
	return STATUS_SUCCESS;
}

static int commit_list(semanage_handle_t *sh, semanage_bool_t **booleans,
		       unsigned int count)
{
	(void)sh;
	for (unsigned int i = 0; i < count; i++) {
		int *value = active_value(sepol_bool_get_name(booleans[i]));
		assert(value);
		*value = sepol_bool_get_value(booleans[i]);
		writes++;
	}
	return STATUS_SUCCESS;
}

static int get_serial(semanage_handle_t *sh)
{
	(void)sh;
	return 1;
}

static void set_active(semanage_handle_t *sh, const char *name, int value)
{
	semanage_bool_t *boolean = create(sh, name, value);
	semanage_bool_key_t *key = NULL;
	assert(semanage_bool_key_create(sh, name, &key) == 0);
	assert(semanage_bool_set_active(sh, key, boolean) == 0);
	semanage_bool_key_free(key);
	semanage_bool_free(boolean);
}

int main(void)
{
	const record_activedb_table_t ratable = { .read_list = read_list,
						  .commit_list = commit_list };
	const struct semanage_policy_table funcs = { .get_serial = get_serial };
	semanage_handle_t sh = { .is_in_transaction = 1, .funcs = &funcs };
	dbase_config_t *active = semanage_bool_dbase_active(&sh);
	assert(dbase_activedb_init(&sh, &SEMANAGE_BOOL_RTABLE, &ratable,
				   &active->dbase) == 0);
	active->dtable = &SEMANAGE_ACTIVEDB_DTABLE;

	/* One boolean is set through the handle; before the commit somebody
	 * else (e.g. setsebool) changes the other one, which must stay. */
	set_active(&sh, "first", 1);
	*active_value("second") = 0;
	assert(active->dtable->flush(&sh, active->dbase) == 0);
	assert(*active_value("first") == 1);
	assert(*active_value("second") == 0);
	assert(writes == 1);

	/* A later commit on the same handle does not repeat the first. */
	*active_value("first") = 0;
	set_active(&sh, "second", 1);
	assert(active->dtable->flush(&sh, active->dbase) == 0);
	assert(*active_value("first") == 0);
	assert(*active_value("second") == 1);
	assert(writes == 2);

	/* Nothing was set: nothing is written. */
	*active_value("second") = 0;
	assert(active->dtable->flush(&sh, active->dbase) == 0);
	assert(*active_value("second") == 0);
	assert(writes == 2);

	dbase_activedb_release(active->dbase);
	printf("Active database flush: 3 commits passed.\n");
	return 0;
}
