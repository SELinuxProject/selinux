#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>
#include <sepol/policydb/services.h>
#include <sepol/sepol.h>

static const char con[] = "system_u:test_r:test_t";

/* String to SID and back: each lookup walks the active policy's tables. */
static void check_context(sepol_security_id_t expected)
{
	sepol_security_id_t sid = 0;
	sepol_security_context_t str = NULL;
	size_t len = 0;

	assert(sepol_context_to_sid(con, strlen(con), &sid) == 0);
	assert(sid == expected);
	assert(sepol_sid_to_context(sid, &str, &len) == 0);
	assert(len == sizeof(con));
	assert(strcmp(str, con) == 0);
	free(str);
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
	sepol_security_id_t sid = 0;
	void *image;
	size_t image_len;
	FILE *fp;

	cil_db_init(&db);
	assert(cil_add_file(db, "load-policy.cil", text, strlen(text)) == 0);
	assert(cil_compile(db) == 0);
	assert(cil_build_policydb(db, &compiled) == 0);
	assert(sepol_policydb_to_image(NULL, compiled, &image, &image_len) ==
	       0);
	sepol_policydb_free(compiled);
	cil_db_destroy(&db);

	/* Load it as the active policy, stored in libsepol's own policydb. */
	fp = fmemopen(image, image_len, "r");
	assert(fp);
	assert(sepol_set_policydb_from_file(fp) == 0);
	fclose(fp);
	assert(sepol_context_to_sid(con, strlen(con), &sid) == 0);
	check_context(sid);

	/* An image that fails to load must not disturb the active policy. */
	assert(sepol_load_policy(image, image_len / 2) == -EINVAL);
	check_context(sid);
	assert(sepol_load_policy(image, 0) == -EINVAL);
	check_context(sid);

	/* A valid image still replaces the active policy afterwards. */
	assert(sepol_load_policy(image, image_len) == 0);
	check_context(sid);

	free(image);
	puts("load policy error: active policy intact after 2 rejected images");
	return 0;
}
