#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb/policydb.h>

/* s0 < s1; c0 can be used with both sensitivities, c1 only with s1. */
static const char *const base =
	"(handleunknown deny) (mls true) "
	"(sid kernel) (sidorder (kernel)) "
	"(category c0) (category c1) (categoryorder (c0 c1)) "
	"(sensitivity s0) (sensitivity s1) (sensitivityorder (s0 s1)) "
	"(sensitivitycategory s0 (c0)) (sensitivitycategory s1 (c0 c1)) "
	"(user u) (role r) (type t) (userrole u r) (roletype r t) "
	"(userlevel u (s0)) (userrange u ((s0) (s1 (c0 c1)))) "
	"(sidcontext kernel (u r t ((s0) (s0)))) "
	"(class file (read)) (classorder (file)) "
	"(allow t self (file (read))) "
	"(macro m ((levelrange l)) (rangetransition t t file l)) ";

static char messages[4096];
static int failures;

static void record_message(__attribute__((unused)) int lvl, const char *msg)
{
	size_t used = strlen(messages);

	snprintf(messages + used, sizeof(messages) - used, "%s", msg);
}

/*
 * Compile the base policy together with the given statements. They must be
 * accepted and yield one range transition if error is NULL, and be rejected
 * with that error otherwise.
 */
static void check(const char *rule, const char *error)
{
	char text[2048];
	cil_db_t *db;
	sepol_policydb_t *pdb = NULL;
	const char *result = NULL;
	int n;

	n = snprintf(text, sizeof(text), "%s%s", base, rule);
	if (n < 0 || (size_t)n >= sizeof(text)) {
		fprintf(stderr, "%s does not fit\n", rule);
		failures++;
		return;
	}

	messages[0] = '\0';
	cil_db_init(&db);
	if (cil_add_file(db, "rangetransition.cil", text, (size_t)n) != 0) {
		result = "was not parsed";
	} else if (cil_compile(db) != 0) {
		if (error == NULL) {
			result = "was rejected";
		} else if (strstr(messages, error) == NULL) {
			result = "was rejected for another reason";
		}
	} else if (error != NULL) {
		result = "was accepted";
	} else if (cil_build_policydb(db, &pdb) != 0) {
		result = "was not built";
	} else if (pdb->p.range_tr->nel != 1) {
		result = "did not yield one range transition";
	}

	if (result != NULL) {
		fprintf(stderr, "%s %s\n%s", rule, result, messages);
		failures++;
	}
	sepol_policydb_free(pdb);
	cil_db_destroy(&db);
}

int main(void)
{
	cil_set_log_handler(record_message);

	/* Valid ranges: in place, as a macro argument and by name. */
	check("(rangetransition t t file ((s0) (s0)))", NULL);
	check("(rangetransition t t file ((s0 (c0)) (s1 (c0 c1))))", NULL);
	check("(call m (((s0) (s1))))", NULL);
	check("(levelrange l ((s0) (s1))) (rangetransition t t file l)", NULL);

	/* A range given by name is verified where it is declared. */
	check("(levelrange l ((s1) (s0))) (rangetransition t t file l)",
	      "Sensitivity s0 does not dominate s1");

	/* A range given in place is verified like one given by name. */
	check("(rangetransition t t file ((s1) (s0)))",
	      "Sensitivity s0 does not dominate s1");
	check("(optional o (rangetransition t t file ((s1) (s0))))",
	      "Sensitivity s0 does not dominate s1");
	check("(rangetransition t t file ((s0 (c0)) (s1)))",
	      "Low level category set must be a subset");
	check("(rangetransition t t file ((s0 (c1)) (s1 (c1))))",
	      "Low level sensitivity and categories are not associated");
	check("(rangetransition t t file ((s0) (s0 (c1))))",
	      "High level sensitivity and categories are not associated");

	/* So is a range given in place as a macro argument. */
	check("(call m (((s1) (s0))))", "Sensitivity s0 does not dominate s1");

	if (failures != 0) {
		fprintf(stderr, "cil rangetransition: %d failed\n", failures);
		return 1;
	}
	puts("cil rangetransition: 4 valid and 7 invalid ranges passed");
	return 0;
}
