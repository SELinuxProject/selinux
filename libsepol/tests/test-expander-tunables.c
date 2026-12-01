/*
 *  This library is free software; you can redistribute it and/or
 *  modify it under the terms of the GNU Lesser General Public
 *  License as published by the Free Software Foundation; either
 *  version 2.1 of the License, or (at your option) any later version.
 *
 *  This library is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 *  Lesser General Public License for more details.
 *
 *  You should have received a copy of the GNU Lesser General Public
 *  License along with this library; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
 */

#include "test-expander-tunables.h"
#include "helpers.h"

#include <sepol/handle.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/conditional.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>
#include <CUnit/Basic.h>

extern int mls;

static unsigned int tunables_count_avrules(const avrule_t *rule)
{
	unsigned int count = 0;

	for (; rule; rule = rule->next)
		count++;

	return count;
}

static int tunables_has_bool(const policydb_t *p, const char *name)
{
	return hashtab_search(p->p_bools.table, name) != NULL;
}

static uint32_t tunables_perm(const policydb_t *p, const char *tclass,
			      const char *perm)
{
	const class_datum_t *cladatum;
	const perm_datum_t *perdatum;

	cladatum = hashtab_search(p->p_classes.table, tclass);
	CU_ASSERT_PTR_NOT_NULL_FATAL(cladatum);
	perdatum = hashtab_search(cladatum->permissions.table, perm);
	CU_ASSERT_PTR_NOT_NULL_FATAL(perdatum);

	return UINT32_C(1) << (perdatum->s.value - 1);
}

/* The permissions that avtab allows tun_src_t on tun_tgt_t for tclass. */
static uint32_t tunables_allowed(const policydb_t *p, avtab_t *avtab,
				 const char *tclass)
{
	const type_datum_t *src, *tgt;
	const class_datum_t *cladatum;
	avtab_key_t key;
	avtab_ptr_t node;
	uint32_t perms = 0;

	src = hashtab_search(p->p_types.table, "tun_src_t");
	CU_ASSERT_PTR_NOT_NULL_FATAL(src);
	tgt = hashtab_search(p->p_types.table, "tun_tgt_t");
	CU_ASSERT_PTR_NOT_NULL_FATAL(tgt);
	cladatum = hashtab_search(p->p_classes.table, tclass);
	CU_ASSERT_PTR_NOT_NULL_FATAL(cladatum);

	key.source_type = src->s.value;
	key.target_type = tgt->s.value;
	key.target_class = cladatum->s.value;
	key.specified = AVTAB_ALLOWED;

	for (node = avtab_search_node(avtab, &key); node;
	     node = avtab_search_node_next(node, key.specified))
		perms |= node->datum.data;

	return perms;
}

/*
 * Expanding a base must add the effective branch of its tunables to the
 * unconditional rules of the expanded policy only. The base itself has to
 * keep both branches under the tunable, so that it can still be written,
 * or expanded once more with tunables preserved.
 */
void test_expander_tunables_base_intact(void)
{
	policydb_t tun_basemod, expanded, preserved;
	sepol_handle_t *handle;
	avrule_decl_t *decl;
	cond_node_t *cond;
	unsigned int num_avrules, num_conds = 0;
	uint32_t file_read, file_write, dir_read, dir_write, perms;

	if (test_load_policy(&tun_basemod, POLICY_BASE, mls, "test-expander",
			     "tunable-base.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &tun_basemod, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	decl = tun_basemod.global->branch_list;
	num_avrules = tunables_count_avrules(decl->avrules);

	/* tunables discarded: only the effective branches, unconditionally */
	if (policydb_init(&expanded))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &tun_basemod, &expanded, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	file_read = tunables_perm(&expanded, "file", "read");
	file_write = tunables_perm(&expanded, "file", "write");
	dir_read = tunables_perm(&expanded, "dir", "read");
	dir_write = tunables_perm(&expanded, "dir", "write");

	CU_ASSERT_FALSE(tunables_has_bool(&expanded, "tun_on"));
	CU_ASSERT_FALSE(tunables_has_bool(&expanded, "tun_off"));
	perms = tunables_allowed(&expanded, &expanded.te_avtab, "file");
	CU_ASSERT_EQUAL(perms, file_read);
	perms = tunables_allowed(&expanded, &expanded.te_avtab, "dir");
	CU_ASSERT_EQUAL(perms, dir_write);
	CU_ASSERT_EQUAL(expanded.te_cond_avtab.nel, 0);

	/* the base still has every rule where it was declared */
	CU_ASSERT_EQUAL(tunables_count_avrules(decl->avrules), num_avrules);
	for (cond = decl->cond_list; cond; cond = cond->next) {
		CU_ASSERT_EQUAL(tunables_count_avrules(cond->avtrue_list), 1);
		CU_ASSERT_EQUAL(tunables_count_avrules(cond->avfalse_list), 1);
		num_conds++;
	}
	CU_ASSERT_EQUAL(num_conds, 2);

	/* tunables preserved: both branches, under the booleans only */
	handle = sepol_handle_create();
	CU_ASSERT_PTR_NOT_NULL_FATAL(handle);
	sepol_set_preserve_tunables(handle, 1);

	if (policydb_init(&preserved))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(handle, &tun_basemod, &preserved, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	CU_ASSERT_TRUE(tunables_has_bool(&preserved, "tun_on"));
	CU_ASSERT_TRUE(tunables_has_bool(&preserved, "tun_off"));
	perms = tunables_allowed(&preserved, &preserved.te_avtab, "file");
	CU_ASSERT_EQUAL(perms, 0);
	perms = tunables_allowed(&preserved, &preserved.te_avtab, "dir");
	CU_ASSERT_EQUAL(perms, 0);
	perms = tunables_allowed(&preserved, &preserved.te_cond_avtab, "file");
	CU_ASSERT_EQUAL(perms, file_read | file_write);
	perms = tunables_allowed(&preserved, &preserved.te_cond_avtab, "dir");
	CU_ASSERT_EQUAL(perms, dir_read | dir_write);

	sepol_handle_destroy(handle);
	policydb_destroy(&tun_basemod);
	policydb_destroy(&expanded);
	policydb_destroy(&preserved);
}
