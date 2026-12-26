#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb/policydb.h>

#include "../../src/policydb_validate.h"

int main(void)
{
	/* t0 bounds t1, t1 bounds t2 and t2 bounds t3; t4 is not bounded. */
	const char *text =
		"(handleunknown deny) (mls false) "
		"(sid kernel) (sidorder (kernel)) "
		"(sensitivity s0) (sensitivityorder (s0)) "
		"(user system_u) (role test_r) (type t0) "
		"(userrole system_u test_r) (roletype test_r t0) "
		"(userlevel system_u (s0)) (userrange system_u ((s0) (s0))) "
		"(sidcontext kernel (system_u test_r t0 ((s0) (s0)))) "
		"(class file (read write)) (classorder (file)) "
		"(allow t0 self (file (read))) "
		"(type t1) (type t2) (type t3) (type t4) "
		"(typebounds t0 t1) (typebounds t1 t2) (typebounds t2 t3) ";
	cil_db_t *db;
	sepol_policydb_t *compiled, *loaded;
	type_datum_t *t0, *t1, *t3, *t4;
	void *image;
	size_t image_len;

	cil_db_init(&db);
	assert(cil_add_file(db, "typebounds-depth.cil", text, strlen(text)) ==
	       0);
	assert(cil_compile(db) == 0);
	assert(cil_build_policydb(db, &compiled) == 0);

	/* Three bounds above t3 are as deep as the kernel accepts. */
	assert(sepol_policydb_to_image(NULL, compiled, &image, &image_len) ==
	       0);
	assert(sepol_policydb_create(&loaded) == 0);
	assert(sepol_policydb_from_image(NULL, image, image_len, loaded) == 0);
	free(image);
	assert(policydb_validate(NULL, &loaded->p) == 0);

	t0 = hashtab_search(loaded->p.p_types.table, "t0");
	t1 = hashtab_search(loaded->p.p_types.table, "t1");
	t3 = hashtab_search(loaded->p.p_types.table, "t3");
	t4 = hashtab_search(loaded->p.p_types.table, "t4");
	assert(t0 && t1 && t3 && t4);
	assert(!t0->bounds && t1->bounds == t0->s.value && !t4->bounds);

	/* A fourth bound is too deep. */
	t4->bounds = t3->s.value;
	assert(policydb_validate(NULL, &loaded->p) == -1);

	/* A type bounded by itself. */
	t4->bounds = t4->s.value;
	assert(policydb_validate(NULL, &loaded->p) == -1);
	t4->bounds = 0;

	/* Two types bounding each other. */
	t0->bounds = t1->s.value;
	assert(policydb_validate(NULL, &loaded->p) == -1);
	t0->bounds = 0;

	assert(policydb_validate(NULL, &loaded->p) == 0);

	sepol_policydb_free(loaded);
	sepol_policydb_free(compiled);
	cil_db_destroy(&db);
	puts("typebounds depth: 1 chain and 3 invalid controls passed");
	return 0;
}
