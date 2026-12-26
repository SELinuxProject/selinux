#include "test-cil-constraint-names.h"

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>
#include <sepol/policydb.h>

#include <stdio.h>
#include <stdlib.h>

extern int mls;

#define ARRAY_SIZE(a) (sizeof(a) / sizeof(*a))

static const char *const base_policy =
	"(class process (ptrace)) (classorder (process)) "
	"(sid kernel) (sidorder (kernel)) "
	"(sensitivity s0) (sensitivityorder (s0)) "
	"(user system_u) (role sysadm_r) (type sysadm_t) "
	"(userrole system_u sysadm_r) (roletype sysadm_r sysadm_t) "
	"(userlevel system_u (s0)) (userrange system_u ((s0) (s0))) "
	"(sidcontext kernel (system_u sysadm_r sysadm_t ((s0) (s0)))) "
	"(allow sysadm_t self (process (ptrace)))";

/* The expected compile errors would otherwise clutter the test output. */
static void discard_cil_log(int lvl, const char *msg)
{
	(void)lvl;
	(void)msg;
}

int cil_constraint_names_test_init(void)
{
	cil_set_log_handler(discard_cil_log);
	return 0;
}

int cil_constraint_names_test_cleanup(void)
{
	return 0;
}

/*
 * Compile the base policy together with one constraint statement and return
 * the result of cil_compile(). What CIL accepts, libsepol must be able to
 * read: sepol_policydb_to_image() reads back the image that it wrote.
 */
static int compile_constraint(const char *constraint)
{
	char text[1024];
	cil_db_t *db;
	sepol_policydb_t *compiled = NULL;
	void *image = NULL;
	size_t image_len = 0;
	int n, rc;

	n = snprintf(text, sizeof(text), "(mls %s) %s %s",
		     mls ? "true" : "false", base_policy, constraint);
	CU_ASSERT_FATAL(n > 0 && (size_t)n < sizeof(text));

	cil_db_init(&db);
	CU_ASSERT_EQUAL_FATAL(cil_add_file(db, "constraint.cil", text, n),
			      SEPOL_OK);

	rc = cil_compile(db);
	if (rc == SEPOL_OK) {
		CU_ASSERT_EQUAL_FATAL(cil_build_policydb(db, &compiled),
				      SEPOL_OK);
		CU_ASSERT_EQUAL(sepol_policydb_to_image(NULL, compiled, &image,
							&image_len),
				0);
		free(image);
		sepol_policydb_free(compiled);
	}

	cil_db_destroy(&db);

	return rc;
}

/*
 * Names are compared with eq and neq only. dom, domby and incomp are defined
 * between r1 and r2 and between levels; a binary policy that uses one of
 * them against a name is refused by validate_constraint_nodes().
 */
static void test_cil_constraint_names_operator(void)
{
	static const char *const accepted[] = {
		"(constrain (process (ptrace)) (eq u1 system_u))",
		"(constrain (process (ptrace)) (neq r1 sysadm_r))",
		"(constrain (process (ptrace)) (eq t2 (sysadm_t)))",
		"(constrain (process (ptrace)) (dom r1 r2))",
		"(constrain (process (ptrace)) (domby r1 r2))",
		"(constrain (process (ptrace)) (incomp r1 r2))",
		"(validatetrans process (eq u3 system_u))",
		"(validatetrans process (neq r3 sysadm_r))",
		"(validatetrans process (eq t3 sysadm_t))",
	};
	static const char *const ops[] = { "dom", "domby", "incomp" };
	static const char *const operands[][2] = {
		{ "u1", "system_u" }, { "u2", "system_u" },
		{ "r1", "sysadm_r" }, { "r2", "sysadm_r" },
		{ "t1", "sysadm_t" }, { "t2", "sysadm_t" },
	};
	static const char *const xoperands[][2] = {
		{ "u3", "system_u" },
		{ "r3", "sysadm_r" },
		{ "t3", "sysadm_t" },
	};
	char constraint[128];
	size_t i, j;

	for (i = 0; i < ARRAY_SIZE(accepted); i++)
		CU_ASSERT_EQUAL(compile_constraint(accepted[i]), SEPOL_OK);

	for (i = 0; i < ARRAY_SIZE(ops); i++) {
		for (j = 0; j < ARRAY_SIZE(operands); j++) {
			snprintf(constraint, sizeof(constraint),
				 "(constrain (process (ptrace)) (%s %s %s))",
				 ops[i], operands[j][0], operands[j][1]);
			CU_ASSERT_NOT_EQUAL(compile_constraint(constraint),
					    SEPOL_OK);
		}
		for (j = 0; j < ARRAY_SIZE(xoperands); j++) {
			snprintf(constraint, sizeof(constraint),
				 "(validatetrans process (%s %s %s))", ops[i],
				 xoperands[j][0], xoperands[j][1]);
			CU_ASSERT_NOT_EQUAL(compile_constraint(constraint),
					    SEPOL_OK);
		}
	}
}

int cil_constraint_names_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "cil_constraint_names_operator",
				test_cil_constraint_names_operator)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
