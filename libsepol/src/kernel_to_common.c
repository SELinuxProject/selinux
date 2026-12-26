#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/hashtab.h>
#include <sepol/policydb/symtab.h>

#include "debug.h"
#include "private.h"
#include "kernel_to_common.h"

void sepol_indent(FILE *out, int indent)
{
	if (fprintf(out, "%*s", indent * 4, "") < 0) {
		ERR(NULL, "Failed to write to output");
	}
}

void sepol_printf(FILE *out, const char *fmt, ...)
{
	va_list argptr;
	va_start(argptr, fmt);
	if (vfprintf(out, fmt, argptr) < 0) {
		ERR(NULL, "Failed to write to output");
	}
	va_end(argptr);
}

char *create_str(const char *fmt, ...)
{
	char *str;
	va_list vargs;
	int rc;

	va_start(vargs, fmt);
	rc = vasprintf(&str, fmt, vargs);
	va_end(vargs);

	if (rc == -1)
		return NULL;

	return str;
}

int strs_init(struct strs **strs, size_t size)
{
	struct strs *new;

	if (size == 0) {
		size = 1;
	}

	*strs = NULL;

	new = malloc(sizeof(struct strs));
	if (!new) {
		ERR(NULL, "Out of memory");
		return -1;
	}

	new->list = calloc(size, sizeof(char *));
	if (!new->list) {
		ERR(NULL, "Out of memory");
		free(new);
		return -1;
	}

	new->num = 0;
	new->size = size;

	*strs = new;

	return 0;
}

void strs_destroy(struct strs **strs)
{
	if (!strs || !*strs) {
		return;
	}

	free((*strs)->list);
	(*strs)->list = NULL;
	(*strs)->num = 0;
	(*strs)->size = 0;
	free(*strs);
	*strs = NULL;
}

void strs_free_all(struct strs *strs)
{
	if (!strs) {
		return;
	}

	while (strs->num > 0) {
		strs->num--;
		free(strs->list[strs->num]);
	}
}

int strs_add(struct strs *strs, char *s)
{
	if (strs->num + 1 > strs->size) {
		char **new;
		size_t i = strs->size;
		size_t new_size;
		if (__builtin_mul_overflow(strs->size, 2, &new_size)) {
			ERR(NULL, "Overflow");
			return -1;
		}
		new = reallocarray(strs->list, new_size, sizeof(char *));
		if (!new) {
			ERR(NULL, "Out of memory");
			return -1;
		}
		strs->list = new;
		strs->size = new_size;
		memset(&strs->list[i], 0, sizeof(char *) * (strs->size - i));
	}

	strs->list[strs->num] = s;
	strs->num++;

	return 0;
}

int strs_create_and_add(struct strs *strs, const char *fmt, ...)
{
	char *str;
	va_list vargs;
	int rc;

	va_start(vargs, fmt);
	rc = vasprintf(&str, fmt, vargs);
	va_end(vargs);

	if (rc == -1)
		goto exit;

	rc = strs_add(strs, str);
	if (rc != 0) {
		free(str);
		goto exit;
	}

	return 0;

exit:
	return rc;
}

char *strs_remove_last(struct strs *strs)
{
	if (strs->num == 0) {
		return NULL;
	}
	strs->num--;
	return strs->list[strs->num];
}

int strs_add_at_index(struct strs *strs, char *s, size_t index)
{
	if (index >= strs->size) {
		char **new;
		size_t i = strs->size;
		size_t new_size = strs->size;
		while (index >= new_size) {
			if (__builtin_mul_overflow(new_size, 2, &new_size)) {
				ERR(NULL, "Overflow");
				return -1;
			}
		}
		new = reallocarray(strs->list, new_size, sizeof(char *));
		if (!new) {
			ERR(NULL, "Out of memory");
			return -1;
		}
		strs->list = new;
		strs->size = new_size;
		memset(&strs->list[i], 0, sizeof(char *) * (strs->size - i));
	}

	strs->list[index] = s;
	if (index >= strs->num) {
		strs->num = index + 1;
	}

	return 0;
}

char *strs_read_at_index(struct strs *strs, size_t index)
{
	if (index >= strs->num) {
		return NULL;
	}

	return strs->list[index];
}

static int strs_cmp(const void *a, const void *b)
{
	char *const *aa = a;
	char *const *bb = b;
	return strcmp(*aa, *bb);
}

void strs_sort(struct strs *strs)
{
	if (strs->num == 0) {
		return;
	}
	qsort(strs->list, strs->num, sizeof(char *), strs_cmp);
}

unsigned strs_num_items(const struct strs *strs)
{
	return strs->num;
}

size_t strs_len_items(const struct strs *strs)
{
	unsigned i;
	size_t len = 0;

	for (i = 0; i < strs->num; i++) {
		if (!strs->list[i])
			continue;
		if (__builtin_add_overflow(len, strlen(strs->list[i]), &len)) {
			return SIZE_MAX;
		}
	}

	return len;
}

char *strs_to_str(const struct strs *strs)
{
	char *str = NULL;
	size_t len = 0;
	char *p;
	unsigned i;
	int rc;

	if (strs->num == 0) {
		goto exit;
	}

	/* strs->num added because either ' ' or '\0' follows each item */
	if (__builtin_add_overflow(strs_len_items(strs), strs->num, &len)) {
		ERR(NULL, "Overflow");
		goto exit;
	}
	str = malloc(len);
	if (!str) {
		ERR(NULL, "Out of memory");
		goto exit;
	}

	p = str;
	for (i = 0; i < strs->num; i++) {
		if (!strs->list[i])
			continue;
		len = strlen(strs->list[i]);
		rc = snprintf(p, len + 1, "%s", strs->list[i]);
		if (rc < 0 || rc > (int)len) {
			free(str);
			str = NULL;
			goto exit;
		}
		p += len;
		if (i < strs->num - 1) {
			*p++ = ' ';
		}
	}

	*p = '\0';

exit:
	return str;
}

void strs_write_each(const struct strs *strs, FILE *out)
{
	unsigned i;

	for (i = 0; i < strs->num; i++) {
		if (!strs->list[i]) {
			continue;
		}
		sepol_printf(out, "%s\n", strs->list[i]);
	}
}

void strs_write_each_indented(const struct strs *strs, FILE *out, int indent)
{
	unsigned i;

	for (i = 0; i < strs->num; i++) {
		if (!strs->list[i]) {
			continue;
		}
		sepol_indent(out, indent);
		sepol_printf(out, "%s\n", strs->list[i]);
	}
}

int hashtab_ordered_to_strs(char *key, void *data, void *args)
{
	struct strs *strs = (struct strs *)args;
	symtab_datum_t *datum = data;

	return strs_add_at_index(strs, key, datum->value - 1);
}

int ebitmap_to_strs(const struct ebitmap *map, struct strs *strs,
		    char **val_to_name)
{
	struct ebitmap_node *node;
	uint32_t i;
	int rc;

	ebitmap_for_each_positive_bit(map, node, i) {
		if (!val_to_name[i])
			continue;

		rc = strs_add(strs, val_to_name[i]);
		if (rc != 0) {
			return -1;
		}
	}

	return 0;
}

char *ebitmap_to_str(const struct ebitmap *map, char **val_to_name, int sort)
{
	struct strs *strs;
	char *str = NULL;
	int rc;

	rc = strs_init(&strs, 32);
	if (rc != 0) {
		goto exit;
	}

	rc = ebitmap_to_strs(map, strs, val_to_name);
	if (rc != 0) {
		goto exit;
	}

	if (sort) {
		strs_sort(strs);
	}

	str = strs_to_str(strs);

exit:
	strs_destroy(&strs);

	return str;
}

/*
 * A constraint expression stores its types twice: names holds the types
 * that are enforced, type_names the types and attributes as they were named
 * in the policy source. An attribute named there does not need to have kept
 * its types in the kernel policy (e.g. "expandattribute ... true"), so only
 * write type_names if it still denotes the enforced types.
 */
char *constraint_expr_types_to_str(const struct policydb *pdb,
				   const struct constraint_expr *expr)
{
	const struct ebitmap *map = &expr->type_names->types;
	struct ebitmap_node *node;
	struct ebitmap types;
	uint32_t i;
	int rc = 0;

	ebitmap_init(&types);

	ebitmap_for_each_positive_bit(map, node, i) {
		if (i >= pdb->p_types.nprim) {
			rc = -1;
			break;
		}
		rc = ebitmap_union(&types, &pdb->attr_type_map[i]);
		if (rc != 0) {
			break;
		}
	}

	if (rc != 0 || !ebitmap_cmp(&types, &expr->names)) {
		map = &expr->names;
	}

	ebitmap_destroy(&types);

	return ebitmap_to_str(map, pdb->p_type_val_to_name, 1);
}

int strs_stack_init(struct strs **stack)
{
	return strs_init(stack, STACK_SIZE);
}

void strs_stack_destroy(struct strs **stack)
{
	return strs_destroy(stack);
}

int strs_stack_push(struct strs *stack, char *s)
{
	return strs_add(stack, s);
}

char *strs_stack_pop(struct strs *stack)
{
	return strs_remove_last(stack);
}

int strs_stack_empty(const struct strs *stack)
{
	return strs_num_items(stack) == 0;
}

struct strs *isids_to_strs(const char *const *sid_to_str, unsigned num_sids,
			   struct ocontext *isids)
{
	struct ocontext *isid;
	struct strs *strs;
	char *sid;
	char unknown[18];
	unsigned i, max;
	int rc;

	rc = strs_init(&strs, num_sids + 1);
	if (rc != 0) {
		goto exit;
	}

	max = 0;
	for (isid = isids; isid != NULL; isid = isid->next) {
		i = isid->sid[0];
		if (i > max) {
			max = i;
		}
	}

	for (i = 1; i <= max; i++) {
		if (i < num_sids && sid_to_str[i]) {
			sid = strdup(sid_to_str[i]);
		} else {
			snprintf(unknown, 18, "%s%u", "UNKNOWN", i);
			sid = strdup(unknown);
		}
		if (!sid) {
			ERR(NULL, "Out of memory");
			goto exit;
		}
		rc = strs_add_at_index(strs, sid, i);
		if (rc != 0) {
			free(sid);
			goto exit;
		}
	}

	return strs;

exit:
	strs_free_all(strs);
	strs_destroy(&strs);
	return NULL;
}

static int compare_ranges(uint64_t l1, uint64_t h1, uint64_t l2, uint64_t h2)
{
	uint64_t d1, d2;

	d1 = h1 - l1;
	d2 = h2 - l2;

	if (d1 < d2) {
		return -1;
	} else if (d1 > d2) {
		return 1;
	} else {
		if (l1 < l2) {
			return -1;
		} else if (l1 > l2) {
			return 1;
		}
	}

	return 0;
}

static int fsuse_data_cmp(const void *a, const void *b)
{
	struct ocontext *const *aa = a;
	struct ocontext *const *bb = b;

	if ((*aa)->v.behavior != (*bb)->v.behavior) {
		if ((*aa)->v.behavior < (*bb)->v.behavior) {
			return -1;
		} else {
			return 1;
		}
	}

	return strcmp((*aa)->u.name, (*bb)->u.name);
}

static int portcon_data_cmp(const void *a, const void *b)
{
	struct ocontext *const *aa = a;
	struct ocontext *const *bb = b;
	int rc;

	rc = compare_ranges((*aa)->u.port.low_port, (*aa)->u.port.high_port,
			    (*bb)->u.port.low_port, (*bb)->u.port.high_port);
	if (rc == 0) {
		if ((*aa)->u.port.protocol < (*bb)->u.port.protocol) {
			rc = -1;
		} else if ((*aa)->u.port.protocol > (*bb)->u.port.protocol) {
			rc = 1;
		}
	}

	return rc;
}

int netif_data_cmp(const void *a, const void *b)
{
	/* keep in sync with cil_post.c:cil_post_netifcon_compare() */
	const struct ocontext *const *aa = a;
	const struct ocontext *const *bb = b;
	const char *a_name = (*aa)->u.name;
	const char *b_name = (*bb)->u.name;
	size_t a_stem = strcspn(a_name, "*?");
	size_t b_stem = strcspn(b_name, "*?");
	size_t a_len = strlen(a_name);
	size_t b_len = strlen(b_name);
	int a_iswildcard = a_stem != a_len;
	int b_iswildcard = b_stem != b_len;
	const char *names[2] = { a_name, b_name };
	size_t literals[2] = { 0, 0 };
	size_t questions[2] = { 0, 0 };
	size_t stars[2] = { 0, 0 };
	const char *p;
	int i, in_star;
	int rc;

	/* order non-wildcards first */
	rc = spaceship_cmp(a_iswildcard, b_iswildcard);
	if (rc)
		return rc;

	/* order non-wildcards alphabetically */
	if (!a_iswildcard)
		return strcmp(a_name, b_name);

	/* order by decreasing stem length */
	rc = spaceship_cmp(a_stem, b_stem);
	if (rc)
		return -rc;

	/*
	 * The first matching entry is used, so a pattern must be ordered
	 * before every pattern that matches a superset of its names. Such a
	 * superset never has more literal characters; with as many literal
	 * characters it never has more '?', and with as many '?' as well it
	 * never has fewer '*'. Wildcards not separated by a literal character
	 * match the same names with any number of '*' among them, so count
	 * at most one '*' per such run.
	 */
	for (i = 0; i < 2; i++) {
		in_star = 0;
		for (p = names[i]; *p; p++) {
			if (*p == '?') {
				questions[i]++;
			} else if (*p == '*') {
				stars[i] += !in_star;
				in_star = 1;
			} else {
				literals[i]++;
				in_star = 0;
			}
		}
	}

	/* order by decreasing number of literal characters */
	rc = spaceship_cmp(literals[0], literals[1]);
	if (rc)
		return -rc;

	/* order by decreasing number of '?' */
	rc = spaceship_cmp(questions[0], questions[1]);
	if (rc)
		return -rc;

	/* order by increasing number of '*' */
	rc = spaceship_cmp(stars[0], stars[1]);
	if (rc)
		return rc;

	/* order alphabetically */
	return strcmp(a_name, b_name);
}

static int node_data_cmp(const void *a, const void *b)
{
	struct ocontext *const *aa = a;
	struct ocontext *const *bb = b;
	int rc;

	rc = memcmp(&(*aa)->u.node.mask, &(*bb)->u.node.mask,
		    sizeof((*aa)->u.node.mask));
	if (rc > 0) {
		return -1;
	} else if (rc < 0) {
		return 1;
	}

	return memcmp(&(*aa)->u.node.addr, &(*bb)->u.node.addr,
		      sizeof((*aa)->u.node.addr));
}

static int node6_data_cmp(const void *a, const void *b)
{
	struct ocontext *const *aa = a;
	struct ocontext *const *bb = b;
	int rc;

	rc = memcmp(&(*aa)->u.node6.mask, &(*bb)->u.node6.mask,
		    sizeof((*aa)->u.node6.mask));
	if (rc > 0) {
		return -1;
	} else if (rc < 0) {
		return 1;
	}

	return memcmp(&(*aa)->u.node6.addr, &(*bb)->u.node6.addr,
		      sizeof((*aa)->u.node6.addr));
}

static int ibpkey_data_cmp(const void *a, const void *b)
{
	int rc;
	struct ocontext *const *aa = a;
	struct ocontext *const *bb = b;

	rc = spaceship_cmp((*aa)->u.ibpkey.subnet_prefix,
			   (*bb)->u.ibpkey.subnet_prefix);
	if (rc)
		return rc;

	return compare_ranges((*aa)->u.ibpkey.low_pkey,
			      (*aa)->u.ibpkey.high_pkey,
			      (*bb)->u.ibpkey.low_pkey,
			      (*bb)->u.ibpkey.high_pkey);
}

static int ibendport_data_cmp(const void *a, const void *b)
{
	int rc;
	struct ocontext *const *aa = a;
	struct ocontext *const *bb = b;

	rc = strcmp((*aa)->u.ibendport.dev_name, (*bb)->u.ibendport.dev_name);
	if (rc)
		return rc;

	return spaceship_cmp((*aa)->u.ibendport.port, (*bb)->u.ibendport.port);
}

static int pirq_data_cmp(const void *a, const void *b)
{
	struct ocontext *const *aa = a;
	struct ocontext *const *bb = b;

	if ((*aa)->u.pirq < (*bb)->u.pirq) {
		return -1;
	} else if ((*aa)->u.pirq > (*bb)->u.pirq) {
		return 1;
	}

	return 0;
}

static int ioport_data_cmp(const void *a, const void *b)
{
	struct ocontext *const *aa = a;
	struct ocontext *const *bb = b;

	return compare_ranges((*aa)->u.ioport.low_ioport,
			      (*aa)->u.ioport.high_ioport,
			      (*bb)->u.ioport.low_ioport,
			      (*bb)->u.ioport.high_ioport);
}

static int iomem_data_cmp(const void *a, const void *b)
{
	struct ocontext *const *aa = a;
	struct ocontext *const *bb = b;

	return compare_ranges((*aa)->u.iomem.low_iomem,
			      (*aa)->u.iomem.high_iomem,
			      (*bb)->u.iomem.low_iomem,
			      (*bb)->u.iomem.high_iomem);
}

static int pcid_data_cmp(const void *a, const void *b)
{
	struct ocontext *const *aa = a;
	struct ocontext *const *bb = b;

	if ((*aa)->u.device < (*bb)->u.device) {
		return -1;
	} else if ((*aa)->u.device > (*bb)->u.device) {
		return 1;
	}

	return 0;
}

static int dtree_data_cmp(const void *a, const void *b)
{
	struct ocontext *const *aa = a;
	struct ocontext *const *bb = b;

	return strcmp((*aa)->u.name, (*bb)->u.name);
}

static int sort_ocontext_data(struct ocontext **ocons,
			      int (*cmp)(const void *, const void *))
{
	struct ocontext *ocon;
	struct ocontext **data;
	unsigned i, num;

	num = 0;
	for (ocon = *ocons; ocon != NULL; ocon = ocon->next) {
		num++;
	}

	if (num == 0) {
		return 0;
	}

	data = calloc(num, sizeof(*data));
	if (!data) {
		ERR(NULL, "Out of memory");
		return -1;
	}

	i = 0;
	for (ocon = *ocons; ocon != NULL; ocon = ocon->next) {
		data[i] = ocon;
		i++;
	}

	qsort(data, num, sizeof(*data), cmp);

	*ocons = data[0];
	for (i = 1; i < num; i++) {
		data[i - 1]->next = data[i];
	}
	data[num - 1]->next = NULL;

	free(data);

	return 0;
}

/*
 * Port and ibpkey contexts are searched for the first entry covering a value,
 * so sorting them changes the meaning of overlapping ranges. They are left in
 * the order of the policy if keep_range_order is set.
 */
int sort_ocontexts(struct policydb *pdb, int keep_range_order)
{
	int rc = 0;

	if (pdb->target_platform == SEPOL_TARGET_SELINUX) {
		rc = sort_ocontext_data(&pdb->ocontexts[5], fsuse_data_cmp);
		if (rc != 0) {
			goto exit;
		}

		if (!keep_range_order) {
			rc = sort_ocontext_data(&pdb->ocontexts[2],
						portcon_data_cmp);
			if (rc != 0) {
				goto exit;
			}
		}

		rc = sort_ocontext_data(&pdb->ocontexts[3], netif_data_cmp);
		if (rc != 0) {
			goto exit;
		}

		rc = sort_ocontext_data(&pdb->ocontexts[4], node_data_cmp);
		if (rc != 0) {
			goto exit;
		}

		rc = sort_ocontext_data(&pdb->ocontexts[6], node6_data_cmp);
		if (rc != 0) {
			goto exit;
		}

		if (!keep_range_order) {
			rc = sort_ocontext_data(&pdb->ocontexts[OCON_IBPKEY],
						ibpkey_data_cmp);
			if (rc != 0) {
				goto exit;
			}
		}

		rc = sort_ocontext_data(&pdb->ocontexts[OCON_IBENDPORT],
					ibendport_data_cmp);
		if (rc != 0) {
			goto exit;
		}
	} else if (pdb->target_platform == SEPOL_TARGET_XEN) {
		rc = sort_ocontext_data(&pdb->ocontexts[1], pirq_data_cmp);
		if (rc != 0) {
			goto exit;
		}

		rc = sort_ocontext_data(&pdb->ocontexts[2], ioport_data_cmp);
		if (rc != 0) {
			goto exit;
		}

		rc = sort_ocontext_data(&pdb->ocontexts[3], iomem_data_cmp);
		if (rc != 0) {
			goto exit;
		}

		rc = sort_ocontext_data(&pdb->ocontexts[4], pcid_data_cmp);
		if (rc != 0) {
			goto exit;
		}

		rc = sort_ocontext_data(&pdb->ocontexts[5], dtree_data_cmp);
		if (rc != 0) {
			goto exit;
		}
	}

exit:
	if (rc != 0) {
		ERR(NULL, "Error sorting ocontexts");
	}

	return rc;
}

int check_for_supported_policy(struct policydb *pdb)
{
	if (pdb == NULL) {
		ERR(NULL, "No policy");
		return -1;
	}

	if (pdb->policy_type != SEPOL_POLICY_KERN) {
		ERR(NULL, "Policy is not a kernel policy");
		return -1;
	}

	return 0;
}

/* Bare, CIL takes these words as operands; only in a list are they names */
int is_cil_constraint_operand(const char *name)
{
	static const char *const operands[] = { "u1", "u2", "u3", "r1", "r2",
						"r3", "t1", "t2", "t3", "l1",
						"l2", "h1", "h2" };
	size_t i;

	for (i = 0; i < ARRAY_SIZE(operands); i++) {
		if (strcmp(name, operands[i]) == 0)
			return 1;
	}

	return 0;
}
