#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/hashtab.h>

typedef unsigned int (*hash_fn)(hashtab_t h, const_hashtab_key_t key);
typedef int (*cmp_fn)(hashtab_t h, const_hashtab_key_t key1,
		      const_hashtab_key_t key2);

static unsigned int calls;
static unsigned int fail_at;

hashtab_t __real_hashtab_create(hash_fn hash, cmp_fn cmp, unsigned int size);
hashtab_t __wrap_hashtab_create(hash_fn hash, cmp_fn cmp, unsigned int size);

hashtab_t __wrap_hashtab_create(hash_fn hash, cmp_fn cmp, unsigned int size)
{
	if (++calls == fail_at)
		return NULL;
	return __real_hashtab_create(hash, cmp, size);
}

static const char policy[] =
	"(handleunknown deny) (mls false) "
	"(sid kernel) (sidorder (kernel)) "
	"(sensitivity s0) (sensitivityorder (s0)) "
	"(user system_u) (role test_r) (type test_t) "
	"(userrole system_u test_r) (roletype test_r test_t) "
	"(userlevel system_u (s0)) (userrange system_u ((s0) (s0))) "
	"(sidcontext kernel (system_u test_r test_t ((s0) (s0)))) "
	"(class file (read write getattr)) (classorder (file)) "
	"(allow test_t self (file (read))) "
	"(boolean b false) "
	"(booleanif b "
	"  (true (allow test_t self (file (write)))) "
	"  (false (allow test_t self (file (getattr)))))";

int main(void)
{
	cil_db_t *db;
	sepol_policydb_t *pdb;
	unsigned int first, last;

	cil_db_init(&db);
	assert(cil_add_file(db, "hashtab-failure.cil", policy,
			    strlen(policy)) == 0);
	assert(cil_compile(db) == 0);

	/* Skip the tables a new policydb sets up before CIL fills it. */
	calls = 0;
	assert(sepol_policydb_create(&pdb) == 0);
	first = calls + 1;
	sepol_policydb_free(pdb);

	calls = 0;
	assert(cil_build_policydb(db, &pdb) == 0);
	last = calls;
	sepol_policydb_free(pdb);

	/* Three policy-wide tables plus two per branch of the booleanif. */
	assert(last - first + 1 >= 7);

	for (fail_at = first; fail_at <= last; fail_at++) {
		calls = 0;
		pdb = NULL;
		assert(cil_build_policydb(db, &pdb) != 0);
		assert(pdb == NULL);
	}

	cil_db_destroy(&db);
	printf("cil hashtab failure: %u failed allocations reported\n",
	       last - first + 1);
	return 0;
}
