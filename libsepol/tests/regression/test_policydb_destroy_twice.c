/*
 * A policy that cannot be read is destroyed by the function that read it,
 * and its owner destroys it again: when it is freed, or when the next
 * policy is read into it.
 */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/context.h>
#include <sepol/debug.h>
#include <sepol/handle.h>
#include <sepol/policydb.h>
#include <sepol/policydb/services.h>
#include <sepol/sepol.h>

static const char con[] = "system_u:test_r:test_t";
static const char garbage[] = "this is not a binary policy\n";

static sepol_handle_t *handle;

/* sepol_policydb_free() is the only way to release a sepol_policydb_t. */
static void image_refused(void *image, size_t len)
{
	sepol_policydb_t *p;

	assert(sepol_policydb_create(&p) == 0);
	assert(sepol_policydb_from_image(handle, image, len, p) < 0);
	sepol_policydb_free(p);
}

static int set_policydb(const void *image, size_t len)
{
	FILE *fp = fmemopen((void *)image, len, "r");
	int rc;

	assert(fp);
	rc = sepol_set_policydb_from_file(fp);
	fclose(fp);
	return rc;
}

int main(void)
{
	const char *text =
		"(handleunknown deny) (mls false) "
		"(sid kernel) (sidorder (kernel)) "
		"(sensitivity s0) (sensitivityorder (s0)) "
		"(user system_u) (role test_r) (type test_t) "
		"(userrole system_u test_r) (roletype test_r test_t) "
		"(userlevel system_u (s0)) (userrange system_u ((s0) (s0))) "
		"(sidcontext kernel (system_u test_r test_t ((s0) (s0)))) "
		"(class file (read write)) (classorder (file)) "
		"(allow test_t self (file (read))) ";
	cil_db_t *db;
	sepol_policydb_t *compiled;
	void *image;
	size_t len;

	handle = sepol_handle_create();
	assert(handle);
	/* Every failure here is expected: do not report them. */
	sepol_msg_set_callback(handle, NULL, NULL);
	sepol_debug(0);

	cil_db_init(&db);
	assert(cil_add_file(db, "policy.cil", text, strlen(text)) == 0);
	assert(cil_compile(db) == 0);
	assert(cil_build_policydb(db, &compiled) == 0);
	assert(sepol_policydb_to_image(NULL, compiled, &image, &len) == 0);
	sepol_policydb_free(compiled);
	cil_db_destroy(&db);

	/* Refused at the magic number, and after a part of it was read. */
	image_refused((void *)garbage, sizeof(garbage));
	image_refused(image, 0);
	image_refused(image, len / 2);

	/*
	 * The policy that the library keeps itself: after a file that cannot
	 * be read there is none, which is not a reason to fail the next
	 * read, and contexts are checked against no policy.
	 */
	assert(set_policydb(garbage, sizeof(garbage)) < 0);
	assert(sepol_check_context(con) < 0);
	assert(set_policydb(image, len / 2) < 0);
	assert(sepol_check_context(con) < 0);
	assert(set_policydb(image, len) == 0);
	assert(sepol_check_context(con) == 0);
	assert(set_policydb(garbage, sizeof(garbage)) < 0);
	assert(sepol_check_context(con) < 0);
	assert(set_policydb(image, len) == 0);
	assert(sepol_check_context(con) == 0);

	free(image);
	sepol_handle_destroy(handle);
	puts("policydb destroy twice: 11 cases passed");
	return 0;
}
