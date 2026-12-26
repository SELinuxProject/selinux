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

#include "test-expander-neverallowxperm.h"
#include "helpers.h"

#include <sepol/policydb/policydb.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>
#include <CUnit/Basic.h>

#include <stdlib.h>

extern int mls;

static uint32_t nax_value(const policydb_t *p, int symtab, const char *name)
{
	const symtab_datum_t *datum =
		hashtab_search(p->symtab[symtab].table, name);

	CU_ASSERT_PTR_NOT_NULL_FATAL(datum);
	return datum->value;
}

static void nax_key(const policydb_t *p, const char *target, const char *tclass,
		    avtab_key_t *key)
{
	key->source_type = nax_value(p, SYM_TYPES, "subject_t");
	key->target_type = nax_value(p, SYM_TYPES, target);
	key->target_class = nax_value(p, SYM_CLASSES, tclass);
	key->specified = AVTAB_XPERMS_NEVERALLOW;
}

static unsigned int nax_count_entries(avtab_t *avtab, avtab_key_t *key)
{
	avtab_ptr_t node;
	unsigned int count = 0;

	for (node = avtab_search_node(avtab, key); node;
	     node = avtab_search_node_next(node, key->specified))
		count++;

	return count;
}

/* Bitmap of the key's entry for this kind and driver; it has to be there. */
static const uint32_t *nax_perms(avtab_t *avtab, avtab_key_t *key,
				 uint8_t specified, uint8_t driver)
{
	avtab_ptr_t node;

	for (node = avtab_search_node(avtab, key); node;
	     node = avtab_search_node_next(node, key->specified)) {
		if (node->datum.xperms->specified == specified &&
		    node->datum.xperms->driver == driver)
			break;
	}

	CU_ASSERT_PTR_NOT_NULL_FATAL(node);
	return node->datum.xperms->perms;
}

static unsigned int nax_count_bits(const uint32_t *perms)
{
	unsigned int i, count = 0;

	for (i = 0; i < EXTENDED_PERMS_LEN * 32; i++)
		count += xperm_test(i, perms);

	return count;
}

static void nax_check(const policydb_t *p, avtab_t *avtab, int attr_expanded)
{
	avtab_key_t key;
	const uint32_t *perms;

	/* two drivers give two entries, rules of one driver share theirs */
	nax_key(p, "object_t", "file", &key);
	CU_ASSERT_EQUAL(nax_count_entries(avtab, &key), 2);
	perms = nax_perms(avtab, &key, AVTAB_XPERMS_IOCTLFUNCTION, 0x12);
	CU_ASSERT_EQUAL(nax_count_bits(perms), attr_expanded ? 3 : 2);
	CU_ASSERT_TRUE(xperm_test(0x11, perms));
	CU_ASSERT_TRUE(xperm_test(0x33, perms));
	if (attr_expanded)
		CU_ASSERT_TRUE(xperm_test(0x44, perms));
	perms = nax_perms(avtab, &key, AVTAB_XPERMS_IOCTLFUNCTION, 0x56);
	CU_ASSERT_EQUAL(nax_count_bits(perms), 1);
	CU_ASSERT_TRUE(xperm_test(0x22, perms));

	/* a complement: whole drivers beside the functions of one driver */
	nax_key(p, "other_t", "file", &key);
	CU_ASSERT_EQUAL(nax_count_entries(avtab, &key), 2);
	perms = nax_perms(avtab, &key, AVTAB_XPERMS_IOCTLDRIVER, 0);
	CU_ASSERT_EQUAL(nax_count_bits(perms), 255);
	CU_ASSERT_FALSE(xperm_test(0x12, perms));
	perms = nax_perms(avtab, &key, AVTAB_XPERMS_IOCTLFUNCTION, 0x12);
	CU_ASSERT_EQUAL(nax_count_bits(perms), 255);
	CU_ASSERT_FALSE(xperm_test(0x11, perms));

	/* same driver byte, but ioctl and nlmsg do not share an entry */
	nax_key(p, "object_t", "netlink_route_socket", &key);
	CU_ASSERT_EQUAL(nax_count_entries(avtab, &key), 2);
	perms = nax_perms(avtab, &key, AVTAB_XPERMS_IOCTLFUNCTION, 0x12);
	CU_ASSERT_EQUAL(nax_count_bits(perms), 1);
	CU_ASSERT_TRUE(xperm_test(0x11, perms));
	perms = nax_perms(avtab, &key, AVTAB_XPERMS_NLMSG, 0x12);
	CU_ASSERT_EQUAL(nax_count_bits(perms), 1);
	CU_ASSERT_TRUE(xperm_test(0x22, perms));
}

static int nax_copy(avtab_key_t *key, avtab_datum_t *datum, void *args)
{
	return avtab_insert(args, key, datum);
}

/*
 * An expanded neverallowxperm rule gets an entry of its own for each
 * kind of extended permission and each driver, just as allowxperm,
 * auditallowxperm and dontauditxperm rules do.
 */
void test_expander_neverallowxperm(void)
{
	policydb_t base, out;
	avtab_t expanded, copy;
	uint32_t *typemap, i;

	if (test_load_policy(&base, POLICY_BASE, mls, "test-expander",
			     "neverallowxperm.conf"))
		CU_FAIL_FATAL("Failed to load policy");

	if (link_modules(NULL, &base, NULL, 0, 0))
		CU_FAIL_FATAL("Failed to link base module");

	if (policydb_init(&out))
		CU_FAIL_FATAL("Failed to initialize policy");

	if (expand_module(NULL, &base, &out, 0, 0))
		CU_FAIL_FATAL("Failed to expand policy");

	typemap = calloc(base.p_types.nprim, sizeof(*typemap));
	CU_ASSERT_PTR_NOT_NULL_FATAL(typemap);
	for (i = 0; i < base.p_types.nprim; i++)
		typemap[i] =
			nax_value(&out, SYM_TYPES, base.p_type_val_to_name[i]);

	avtab_destroy(&out.te_avtab);
	avtab_destroy(&out.te_cond_avtab);
	if (expand_module_avrules(NULL, &base, &out, typemap, NULL, NULL, NULL,
				  0, 1))
		CU_FAIL_FATAL("Failed to expand rules");
	nax_check(&out, &out.te_avtab, 0);

	avtab_init(&expanded);
	if (expand_avtab(&out, &out.te_avtab, &expanded))
		CU_FAIL_FATAL("Failed to expand attributes");
	nax_check(&out, &expanded, 1);

	avtab_init(&copy);
	if (avtab_alloc(&copy, out.te_avtab.nel) ||
	    avtab_map(&out.te_avtab, nax_copy, &copy))
		CU_FAIL_FATAL("Failed to copy rules");
	nax_check(&out, &copy, 0);

	avtab_destroy(&copy);
	avtab_destroy(&expanded);
	free(typemap);
	policydb_destroy(&out);
	policydb_destroy(&base);
}
