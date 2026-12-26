#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/policydb.h>

#include "../../cil/src/cil_binary.h"

static const char base[] =
	"(handleunknown deny) (mls false) "
	"(sid kernel) (sidorder (kernel)) "
	"(sensitivity s0) (sensitivityorder (s0)) "
	"(user system_u) (role test_r) (type test_t) (type a_t) (type b_t) "
	"(userrole system_u test_r) (roletype test_r test_t) "
	"(userlevel system_u (s0)) (userrange system_u ((s0) (s0))) "
	"(sidcontext kernel (system_u test_r test_t ((s0) (s0)))) "
	"(class file (read)) (classorder (file)) "
	"(allow test_t self (file (read))) ";

/* Used in a rule and not empty, so it is kept and pass 2 sets up the maps. */
static const char attr[] = "(typeattribute attr) "
			   "(typeattributeset attr (a_t b_t)) "
			   "(allow test_t attr (file (read))) ";

static sepol_policydb_t *pdb;
static unsigned int calls, fail_at;

void *__real_malloc(size_t size);
void *__wrap_malloc(size_t size);

void *__wrap_malloc(size_t size)
{
	void *ptr;

	/* Count from the moment both maps exist: next come their nodes. */
	if (pdb && pdb->p.attr_type_map && ++calls == fail_at) {
		errno = ENOMEM;
		return NULL;
	}

	/* Poison the block so that an unset pointer in it is a bad one. */
	ptr = __real_malloc(size);
	if (ptr)
		memset(ptr, 0xa5, size);
	return ptr;
}

static int build(cil_db_t *db, unsigned int n)
{
	int rc;

	calls = 0;
	fail_at = n;
	assert(sepol_policydb_create(&pdb) == 0);
	assert(sepol_policydb_set_typevers(pdb, POLICY_KERN) == 0);
	rc = cil_binary_create_allocated_pdb(db, pdb);
	sepol_policydb_free(pdb);
	pdb = NULL;
	return rc;
}

static void check(const char *extra, unsigned int nodes)
{
	cil_db_t *db;
	unsigned int n;

	cil_db_init(&db);
	assert(cil_add_file(db, "base.cil", base, strlen(base)) == 0);
	if (extra)
		assert(cil_add_file(db, "extra.cil", extra, strlen(extra)) ==
		       0);
	assert(cil_compile(db) == 0);

	assert(build(db, 0) == SEPOL_OK);
	for (n = 1; n <= nodes; n++)
		assert(build(db, n) == SEPOL_ERR);

	cil_db_destroy(&db);
}

int main(void)
{
	/* A type takes a node in each of the two maps, an attribute in one. */
	check(NULL, 6);
	check(attr, 7);
	puts("CIL type/attribute map out of memory: 13 cases passed");
	return 0;
}
