#include "test-policy-conf-dotted-names.h"

#include <sepol/cil/cil.h>
#include <sepol/debug.h>
#include <sepol/errcodes.h>
#include <sepol/kernel_to_conf.h>
#include <sepol/policydb.h>
#include <sepol/policydb/policydb.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int mls;

/* the handle of the messages that are logged without one */
extern struct sepol_handle sepol_compat_handle;
extern void sepol_msg_default_handler(void *varg, sepol_handle_t *handle,
				      const char *fmt, ...);

static const char base_policy[] =
	"(class file (read write))\n"
	"(classorder (file))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(type sys_t)\n"
	"(allow sys_t self (file (read write)))\n"
	"(role object_r)\n"
	"(role sys_r)\n"
	"(roletype sys_r sys_t)\n"
	"(user sys_u)\n"
	"(userrole sys_u sys_r)\n"
	"(userlevel sys_u (s0))\n"
	"(userrange sys_u ((s0) (s0)))\n"
	"(sidcontext kernel (sys_u sys_r sys_t ((s0) (s0))))\n";

#define USER(name)                                                   \
	"(user " name ") (userlevel " name " (s0)) (userrange " name \
	" ((s0) (s0)))"
#define WITH_N "checkpolicy, unless it is run with -N,"
#define NO_PARENT(kind, parent)                                                \
	" in a policy.conf: it reads the name as bounds by a " kind " " parent \
	", and there is none\n"
#define BOUNDED(parent)                           \
	" in a policy.conf as bounded by " parent \
	", which it is not in this policy\n"

/*
 * A type, role or user in a CIL block has a dot in its name, which checkpolicy
 * reads as bounds. Each case is a policy and what is said about it when it is
 * written as a policy.conf, if anything.
 */
static const struct {
	const char *cil;
	const char *warning;
} cases[] = {
	{ "(type plain)", NULL },
	/* types: bounded when the declaration is read */
	{ "(type app) (block app (type helper))",
	  "checkpolicy takes the type app.helper" BOUNDED("app") },
	{ "(type real) (typealias app) (typealiasactual app real)"
	  "(block app (type helper))",
	  "checkpolicy takes the type app.helper" BOUNDED("app") },
	{ "(block app (type helper))",
	  "checkpolicy refuses the type app.helper" NO_PARENT("type", "app") },
	{ "(typeattribute app) (typeattributeset app (sys_t))"
	  "(allow app self (file (read))) (block app (type helper))",
	  "checkpolicy refuses the type app.helper" NO_PARENT("type", "app") },
	{ "(type app) (type elsewhere) (block app (type helper))"
	  "(typebounds elsewhere app.helper)",
	  "checkpolicy refuses the type app.helper in a policy.conf: "
	  "it reads the name as bounds by app, "
	  "and the type is bounded by elsewhere\n" },
	/* the bounds that the name stands for */
	{ "(type app) (block app (type helper)) (typebounds app app.helper)",
	  NULL },
	/* roles and users: bounded in the hierarchy check */
	{ "(role a) (block a (role b))",
	  WITH_N " takes the role a.b" BOUNDED("a") },
	{ "(block a (role b))",
	  WITH_N " refuses the role a.b" NO_PARENT("role", "a") },
	{ USER("a") "(block a " USER("b") ")",
	  WITH_N " takes the user a.b" BOUNDED("a") },
	{ "(block a " USER("b") ")",
	  WITH_N " refuses the user a.b" NO_PARENT("user", "a") },
};

static char messages[2048];

static void cil_log_handler(__attribute__((unused)) int lvl, const char *msg)
{
	strncat(messages, msg, sizeof(messages) - strlen(messages) - 1);
}

static void stderr_log_handler(__attribute__((unused)) int lvl, const char *msg)
{
	fprintf(stderr, "%s", msg);
}

__attribute__((format(printf, 3, 4))) static void
sepol_msg_handler(__attribute__((unused)) void *varg,
		  __attribute__((unused)) sepol_handle_t *handle,
		  const char *fmt, ...)
{
	size_t len = strlen(messages);
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(messages + len, sizeof(messages) - len, fmt, ap);
	va_end(ap);
	strncat(messages, "\n", sizeof(messages) - strlen(messages) - 1);
}

int policy_conf_dotted_names_test_init(void)
{
	cil_set_log_handler(cil_log_handler);
	cil_set_log_level(CIL_WARN);
	sepol_msg_set_callback(&sepol_compat_handle, sepol_msg_handler, NULL);
	return 0;
}

/* What the suites after this one get, as before this one */
int policy_conf_dotted_names_test_cleanup(void)
{
	cil_set_log_handler(stderr_log_handler);
	cil_set_log_level(CIL_ERR);
	sepol_msg_set_callback(&sepol_compat_handle, sepol_msg_default_handler,
			       NULL);
	return 0;
}

static void check_messages(const char *warning)
{
	if (warning != NULL) {
		CU_ASSERT_PTR_NOT_NULL(strstr(messages, warning));
	} else {
		CU_ASSERT_PTR_NULL(strstr(messages, "checkpolicy"));
	}
}

static cil_db_t *compile(const char *cil)
{
	cil_db_t *db;

	cil_db_init(&db);
	cil_set_mls(db, mls);
	CU_ASSERT_EQUAL_FATAL(cil_add_file(db, "base.cil", base_policy,
					   strlen(base_policy)),
			      SEPOL_OK);
	CU_ASSERT_EQUAL_FATAL(cil_add_file(db, "case.cil", cil, strlen(cil)),
			      SEPOL_OK);
	CU_ASSERT_EQUAL_FATAL(cil_compile(db), SEPOL_OK);

	return db;
}

/* The policy.conf that is written from CIL, as by secil2conf */
static void test_policy_conf_dotted_names_cil(void)
{
	unsigned i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		cil_db_t *db = compile(cases[i].cil);
		char *conf = NULL;
		size_t len = 0;
		FILE *out = open_memstream(&conf, &len);

		CU_ASSERT_PTR_NOT_NULL_FATAL(out);
		messages[0] = '\0';
		cil_write_policy_conf(out, db);
		CU_ASSERT_EQUAL_FATAL(fclose(out), 0);
		/* it is written all the same */
		CU_ASSERT_PTR_NOT_NULL(strstr(conf, "\nuser sys_u roles"));
		check_messages(cases[i].warning);

		free(conf);
		cil_db_destroy(&db);
	}
}

/* The policy.conf that is written from a kernel policy, as by checkpolicy -F */
static void test_policy_conf_dotted_names_kernel(void)
{
	unsigned i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		cil_db_t *db = compile(cases[i].cil);
		sepol_policydb_t *pdb = NULL;
		char *conf = NULL;
		size_t len = 0;
		FILE *out;

		CU_ASSERT_EQUAL_FATAL(cil_build_policydb(db, &pdb), SEPOL_OK);
		out = open_memstream(&conf, &len);
		CU_ASSERT_PTR_NOT_NULL_FATAL(out);
		messages[0] = '\0';
		CU_ASSERT_EQUAL(sepol_kernel_policydb_to_conf(out, &pdb->p), 0);
		CU_ASSERT_EQUAL_FATAL(fclose(out), 0);
		/* it is written all the same */
		CU_ASSERT_PTR_NOT_NULL(strstr(conf, "\nuser sys_u roles"));
		check_messages(cases[i].warning);

		free(conf);
		sepol_policydb_free(pdb);
		cil_db_destroy(&db);
	}
}

int policy_conf_dotted_names_add_tests(CU_pSuite suite)
{
	if (NULL == CU_add_test(suite, "policy_conf_dotted_names_cil",
				test_policy_conf_dotted_names_cil)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	if (NULL == CU_add_test(suite, "policy_conf_dotted_names_kernel",
				test_policy_conf_dotted_names_kernel)) {
		CU_cleanup_registry();
		return CU_get_error();
	}
	return 0;
}
