#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/errcodes.h>

#include "../../cil/src/cil_internal.h"
#include "../../cil/src/cil_tree.h"

/* Smallest policy the CIL compiler accepts, plus the types used below. */
static const char *const base =
	"(class file (read write)) (class process (fork)) "
	"(classorder (file process)) "
	"(sid kernel) (sidorder (kernel)) "
	"(category c0) (categoryorder (c0)) "
	"(sensitivity s0) (sensitivityorder (s0)) "
	"(sensitivitycategory s0 (c0)) "
	"(user sysu) (role sysr) (type kern) "
	"(roletype sysr kern) (userrole sysu sysr) "
	"(userlevel sysu (s0)) (userrange sysu ((s0) (s0))) "
	"(sidcontext kernel (sysu sysr kern ((s0) (s0)))) "
	"(allow kern self (process (fork))) "
	"(type t1) (type t2) (type t3) (type data) ";

/* Every node with children must have cl_tail on the last of them. */
static unsigned int check_tails(struct cil_tree_node *node)
{
	struct cil_tree_node *child, *last = NULL;
	unsigned int count = 1;

	for (child = node->cl_head; child; child = child->next) {
		assert(child->parent == node);
		count += check_tails(child);
		last = child;
	}
	assert(node->cl_tail == last);

	return count;
}

static void ignore_log(__attribute__((unused)) int lvl,
		       __attribute__((unused)) const char *msg)
{
}

static void check_policy(const char *rules, const char *expected, int result)
{
	char text[4096], *out = NULL;
	size_t out_len = 0;
	cil_db_t *db;
	FILE *file;
	int n;

	n = snprintf(text, sizeof(text), "%s%s", base, rules);
	assert(n > 0 && (size_t)n < sizeof(text));

	file = open_memstream(&out, &out_len);
	assert(file);

	cil_db_init(&db);
	assert(cil_add_file(db, "deny-tail.cil", text, (size_t)n) == SEPOL_OK);
	assert(cil_write_post_ast(file, db) == result);
	assert(fclose(file) == 0);

	assert(check_tails(db->ast->root) > 1);
	if (expected)
		assert(strstr(out, expected));

	free(out);
	cil_db_destroy(&db);
}

int main(void)
{
	char rules[4096];
	size_t used = 0;
	unsigned int i;
	int n;

	/*
	 * The rules written for a deny rule replace the last child of their
	 * container: the matched allow rule is the only statement of a block,
	 */
	check_policy("(block b (allow t1 data (file (read write)))) "
		     "(deny t1 data (file (write)))",
		     "(allow t1 data (file (read)))", SEPOL_OK);
	/* of an optional, */
	check_policy("(optional o (allow t1 data (file (read write)))) "
		     "(deny t1 data (file (write)))",
		     "(allow t1 data (file (read)))", SEPOL_OK);
	/* of a macro call, */
	check_policy("(macro m () (allow t1 data (file (read write)))) "
		     "(call m) (deny t1 data (file (write)))",
		     "(allow t1 data (file (read)))", SEPOL_OK);
	/* it follows the deny rule in a block that holds nothing else, */
	check_policy("(block b (deny t1 data (file (write))) "
		     "(allow t1 data (file (read write))))",
		     "(allow t1 data (file (read)))", SEPOL_OK);
	/* or it is the last statement of the policy. */
	check_policy("(deny t1 data (file (write))) "
		     "(allow t1 data (file (read write)))",
		     "(allow t1 data (file (read)))", SEPOL_OK);

	/* A new attribute is inserted behind the last statement of a block. */
	check_policy("(block b (typeattribute a)) "
		     "(typeattributeset b.a (t1 t2 t3)) "
		     "(allow b.a data (file (read write))) "
		     "(deny t1 data (file (write)))",
		     "(and b.a (not t1))", SEPOL_OK);

	/*
	 * The generated attribute name is taken in the block, so that the
	 * attribute node inserted behind the last statement is unlinked again.
	 */
	n = snprintf(rules, sizeof(rules), "(block b ");
	used += (size_t)n;
	for (i = 32; i < 64; i++) {
		n = snprintf(rules + used, sizeof(rules) - used,
			     "(typeattribute deny_rule_attr_%u) ", i);
		assert(n > 0 && (size_t)n < sizeof(rules) - used);
		used += (size_t)n;
	}
	n = snprintf(rules + used, sizeof(rules) - used,
		     "(typeattribute a)) (typeattributeset b.a (t1 t2 t3)) "
		     "(allow b.a data (file (read write))) "
		     "(deny t1 data (file (write)))");
	assert(n > 0 && (size_t)n < sizeof(rules) - used);
	cil_set_log_handler(ignore_log);
	check_policy(rules, NULL, SEPOL_EEXIST);

	puts("cil deny tail: 6 policies and 1 failed insertion passed");
	return 0;
}
