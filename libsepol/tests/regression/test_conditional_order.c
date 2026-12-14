#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/conditional.h>
#include <sepol/policydb/hashtab.h>
#include <sepol/policydb/policydb.h>

#define NBOOLS 5

struct cond {
	const char *cil;
	int (*eval)(const int *v);
};

static const char *const bool_names[NBOOLS] = { "a", "b", "c", "d", "e" };

static int eval_a_not_b(const int *v)
{
	return v[0] && !v[1];
}

static int eval_b_not_a(const int *v)
{
	return v[1] && !v[0];
}

static int eval_ab_c(const int *v)
{
	return (v[0] || v[1]) && v[2];
}

static int eval_ca_b(const int *v)
{
	return (v[2] || v[0]) && v[1];
}

static int eval_a_not_b_cde(const int *v)
{
	return v[0] && !v[1] && v[2] && v[3] && v[4];
}

static int eval_b_not_a_cde(const int *v)
{
	return v[1] && !v[0] && v[2] && v[3] && v[4];
}

static int eval_a_b(const int *v)
{
	return v[0] && v[1];
}

static int eval_a_or_bc(const int *v)
{
	return v[0] || (v[1] && !v[2]);
}

static const struct cond a_not_b = { "(and a (not b))", eval_a_not_b };
static const struct cond b_not_a = { "(and b (not a))", eval_b_not_a };
static const struct cond ab_c = { "(and (or a b) c)", eval_ab_c };
static const struct cond ca_b = { "(and (or c a) b)", eval_ca_b };
static const struct cond a_not_b_cde = {
	"(and (and a (not b)) (and c (and d e)))", eval_a_not_b_cde
};
static const struct cond b_not_a_cde = {
	"(and (and b (not a)) (and c (and d e)))", eval_b_not_a_cde
};
static const struct cond a_b = { "(and a b)", eval_a_b };
static const struct cond b_a = { "(and b a)", eval_a_b };
static const struct cond a_or_bc = { "(or a (and b (not c)))", eval_a_or_bc };
static const struct cond cb_or_a = { "(or (and (not c) b) a)", eval_a_or_bc };

static int rule_enabled(policydb_t *p, const char *name)
{
	const type_datum_t *type = hashtab_search(p->p_types.table, name);
	const class_datum_t *cls = hashtab_search(p->p_classes.table, "file");
	avtab_key_t key;
	avtab_ptr_t node;

	assert(type && cls);
	key.source_type = type->s.value;
	key.target_type = type->s.value;
	key.target_class = cls->s.value;
	key.specified = AVTAB_ALLOWED;
	node = avtab_search_node(&p->te_cond_avtab, &key);
	assert(node && !avtab_search_node_next(node, AVTAB_ALLOWED));
	return !!(node->key.specified & AVTAB_ENABLED);
}

/*
 * Compile a policy with one rule under each of the two conditions and check
 * how many conditional nodes it has and that each rule is enabled exactly
 * when its own condition is true.
 */
static void check_pair(const struct cond *first, const struct cond *second,
		       unsigned int nodes)
{
	const char *base =
		"(handleunknown deny) (mls false) "
		"(sid kernel) (sidorder (kernel)) "
		"(sensitivity s0) (sensitivityorder (s0)) "
		"(user system_u) (role test_r) (type test_t) "
		"(userrole system_u test_r) (roletype test_r test_t) "
		"(userlevel system_u (s0)) (userrange system_u ((s0) (s0))) "
		"(sidcontext kernel (system_u test_r test_t ((s0) (s0)))) "
		"(class file (read write)) (classorder (file)) "
		"(allow test_t self (file (read))) "
		"(type t1) (type t2) "
		"(boolean a false) (boolean b false) (boolean c false) "
		"(boolean d false) (boolean e false) ";
	char text[2048];
	cil_db_t *db;
	sepol_policydb_t *compiled;
	policydb_t *p;
	cond_node_t *cond;
	cond_bool_datum_t *bools[NBOOLS];
	size_t used;
	unsigned int i, state, count = 0;
	int n, v[NBOOLS];

	used = strlen(base);
	memcpy(text, base, used + 1);
	n = snprintf(text + used, sizeof(text) - used,
		     "(booleanif %s (true (allow t1 self (file (write)))))",
		     first->cil);
	assert(n > 0 && (size_t)n < sizeof(text) - used);
	used += n;
	n = snprintf(text + used, sizeof(text) - used,
		     "(booleanif %s (true (allow t2 self (file (write)))))",
		     second->cil);
	assert(n > 0 && (size_t)n < sizeof(text) - used);
	used += n;
	cil_db_init(&db);
	assert(cil_add_file(db, "conditional-order.cil", text, used) == 0);
	assert(cil_compile(db) == 0);
	assert(cil_build_policydb(db, &compiled) == 0);
	p = &compiled->p;

	for (cond = p->cond_list; cond; cond = cond->next)
		count++;
	assert(count == nodes);
	if (nodes == 2)
		assert(!cond_expr_equal(p->cond_list, p->cond_list->next));

	for (i = 0; i < NBOOLS; i++) {
		bools[i] = hashtab_search(p->p_bools.table, bool_names[i]);
		assert(bools[i]);
	}
	for (state = 0; state < (1U << NBOOLS); state++) {
		for (i = 0; i < NBOOLS; i++) {
			v[i] = !!(state & (1U << i));
			bools[i]->state = v[i];
		}
		assert(evaluate_conds(p) == 0);
		assert(rule_enabled(p, "t1") == first->eval(v));
		assert(rule_enabled(p, "t2") == second->eval(v));
	}

	sepol_policydb_free(compiled);
	cil_db_destroy(&db);
}

int main(void)
{
	/* the same booleans used differently: the conditions stay apart */
	check_pair(&a_not_b, &b_not_a, 2);
	check_pair(&b_not_a, &a_not_b, 2);
	check_pair(&ab_c, &ca_b, 2);
	check_pair(&a_not_b_cde, &b_not_a_cde, 2);
	/* the same condition written in another order: still merged */
	check_pair(&a_b, &b_a, 1);
	check_pair(&a_or_bc, &cb_or_a, 1);
	puts("conditional order: 6 pairs of conditions passed");
	return 0;
}
