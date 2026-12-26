/* After a failed symtab_insert() key and datum still belong to the caller. */
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/policydb/policydb.h>

/* which allocation fails, counting from 1; with 0 none of them does */
static unsigned int fail_at;

void *__real_malloc(size_t size);
void *__wrap_malloc(size_t size);
char *__real_strdup(const char *s);
char *__wrap_strdup(const char *s);

static int fail_allocation(void)
{
	return fail_at && --fail_at == 0;
}

void *__wrap_malloc(size_t size)
{
	return fail_allocation() ? NULL : __real_malloc(size);
}

char *__wrap_strdup(const char *s)
{
	return fail_allocation() ? NULL : __real_strdup(s);
}

static void destroy_type(hashtab_key_t key, hashtab_datum_t datum,
			 void *args __attribute__((unused)))
{
	free(key);
	type_datum_destroy(datum);
	free(datum);
}

/* Add a type and, like the real callers, free it when that is refused. */
static int insert_type(policydb_t *p, const char *name, uint32_t *value,
		       unsigned int fail)
{
	char *key = strdup(name);
	type_datum_t *type = malloc(sizeof(*type));
	int rc;

	assert(key && type);
	type_datum_init(type);
	type->primary = value != NULL;

	fail_at = fail;
	rc = symtab_insert(p, SYM_TYPES, key, type, SCOPE_DECL, 1, value);
	fail_at = 0;

	if (rc != 0) {
		assert(hashtab_search(p->p_types.table, name) != type);
		destroy_type(key, type, NULL);
	}
	return rc;
}

/* Let one allocation after the other fail and retry the insertion each time. */
static unsigned int check_out_of_memory(int primary)
{
	unsigned int n;

	for (n = 1;; n++) {
		policydb_t p;
		scope_datum_t *scope;
		uint32_t value = 0, *valuep = primary ? &value : NULL;
		int rc;

		assert(policydb_init(&p) == 0);
		assert(insert_type(&p, "first_t", &value, 0) == 0);
		assert(value == 1);

		rc = insert_type(&p, "test_t", valuep, n);
		if (rc != 0) {
			assert(rc == -ENOMEM);
			assert(p.p_types.nprim == 1);
			assert(p.p_types.table->nel == 1);
			assert(p.p_types_scope.table->nel == 1);
			assert(insert_type(&p, "test_t", valuep, 0) == 0);
		}

		assert(value == (primary ? 2 : 1));
		assert(p.p_types.nprim == value);
		assert(p.p_types.table->nel == 2);
		scope = hashtab_search(p.p_types_scope.table, "test_t");
		assert(scope && scope->scope == SCOPE_DECL);
		assert(scope->decl_ids_len == 1 && scope->decl_ids[0] == 1);
		policydb_destroy(&p);

		if (rc == 0)
			return n - 1;
	}
}

static void check_scope_conflict(void)
{
	policydb_t p;
	type_datum_t *type;
	uint32_t value;
	char name[] = "test_t";

	assert(policydb_init(&p) == 0);
	assert(insert_type(&p, name, &value, 0) == 0);
	type = hashtab_search(p.p_types.table, name);
	assert(type);

	/* a duplicate is refused and the earlier symbol is kept */
	assert(insert_type(&p, name, &value, 0) == -2);
	assert(hashtab_search(p.p_types.table, name) == type);
	assert(p.p_types.nprim == 1);

	/* with only the scope left, the symbol is added and removed again */
	assert(hashtab_remove(p.p_types.table, name, destroy_type, NULL) == 0);
	assert(insert_type(&p, name, &value, 0) == -2);
	assert(p.p_types.table->nel == 0);
	assert(p.p_types.nprim == 1);

	policydb_destroy(&p);
}

int main(void)
{
	unsigned int failures;

	failures = check_out_of_memory(1);
	assert(failures > 1);
	assert(check_out_of_memory(0) == failures);
	check_scope_conflict();
	printf("symtab insert: %u allocation failures and 2 conflicts passed\n",
	       2 * failures);
	return 0;
}
