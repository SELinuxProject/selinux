// SPDX-License-Identifier: GPL-2.0-or-later

// Package policy answers the questions about a binary SELinux policy
// that the Python semanage asks through setools and sepolicy: which
// types have a given attribute, what the real name of a type alias is,
// which types are permissive and which roles exist. It reads the policy
// with libsepol, so neither Python nor setools are needed.
package policy

/*
#cgo pkg-config: libsepol
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sepol/policydb.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/hashtab.h>
#include <sepol/policydb/ebitmap.h>

static int pol_bit(const ebitmap_t *e, unsigned int bit)
{
	const ebitmap_node_t *n;
	for (n = e->node; n; n = n->next)
		if (bit >= n->startbit && bit < n->startbit + MAPSIZE)
			return (n->map >> (bit - n->startbit)) & 1;
	return 0;
}

static sepol_policydb_t *pol_load(const char *path)
{
	sepol_policy_file_t *pf = NULL;
	sepol_policydb_t *p = NULL;
	FILE *fp = fopen(path, "re");
	if (!fp)
		return NULL;
	if (sepol_policy_file_create(&pf) < 0)
		goto err;
	sepol_policy_file_set_fp(pf, fp);
	if (sepol_policydb_create(&p) < 0)
		goto err;
	if (sepol_policydb_read(p, pf) < 0)
		goto err;
	sepol_policy_file_free(pf);
	fclose(fp);
	return p;
err:
	if (p)
		sepol_policydb_free(p);
	if (pf)
		sepol_policy_file_free(pf);
	fclose(fp);
	return NULL;
}

// hashtab_search() is not exported by libsepol.so; this is the same
// lookup through the hash and compare functions of the table.
static type_datum_t *pol_type(sepol_policydb_t *sp, const char *name)
{
	policydb_t *p = &sp->p;
	hashtab_t h = p->p_types.table;
	unsigned int hv;
	hashtab_ptr_t cur;

	if (!h || !h->htable || !h->size)
		return NULL;
	hv = h->hash_value(h, name);
	if (hv >= h->size)
		return NULL;
	for (cur = h->htable[hv]; cur; cur = cur->next)
		if (h->keycmp(h, name, cur->key) == 0)
			return cur->datum;
	return NULL;
}

// The real name of a type or alias; NULL if name is not a type.
static const char *pol_real_type(sepol_policydb_t *sp, const char *name)
{
	policydb_t *p = &sp->p;
	type_datum_t *t = pol_type(sp, name);
	if (!t || t->flavor == TYPE_ATTRIB)
		return NULL;
	if (t->flavor == TYPE_ALIAS || !t->primary) {
		if (t->s.value == 0 || t->s.value > p->p_types.nprim)
			return NULL;
		return p->p_type_val_to_name[t->s.value - 1];
	}
	return name;
}

// Types with the attribute name; the caller frees the array (not the
// strings). Returns the count, or -1 if name is not an attribute.
static int pol_attr_types(sepol_policydb_t *sp, const char *name, const char ***out)
{
	policydb_t *p = &sp->p;
	type_datum_t *t = pol_type(sp, name);
	ebitmap_node_t *n;
	unsigned int bit;
	int count = 0;
	const char **res;

	if (!t || t->flavor != TYPE_ATTRIB)
		return -1;
	if (t->s.value == 0 || t->s.value > p->p_types.nprim || !p->attr_type_map)
		return -1;
	res = calloc(p->p_types.nprim + 1, sizeof(char *));
	if (!res)
		return -1;
	ebitmap_for_each_positive_bit(&p->attr_type_map[t->s.value - 1], n, bit) {
		type_datum_t *m;
		if (bit >= p->p_types.nprim)
			continue;
		m = p->type_val_to_struct[bit];
		if (!m || m->flavor == TYPE_ATTRIB || bit == t->s.value - 1)
			continue;
		res[count++] = p->p_type_val_to_name[bit];
	}
	*out = res;
	return count;
}

// Permissive types in the order setools lists them (hash table order).
static int pol_permissive(sepol_policydb_t *sp, const char ***out)
{
	policydb_t *p = &sp->p;
	hashtab_t h = p->p_types.table;
	unsigned int i;
	hashtab_ptr_t cur;
	int count = 0;
	const char **res = calloc(h->nel + 1, sizeof(char *));

	if (!res)
		return -1;
	for (i = 0; i < h->size; i++)
		for (cur = h->htable[i]; cur; cur = cur->next) {
			type_datum_t *t = cur->datum;
			if (t->flavor != TYPE_TYPE || !t->primary)
				continue;
			if ((t->flags & TYPE_FLAGS_PERMISSIVE) ||
			    pol_bit(&p->permissive_map, t->s.value))
				res[count++] = cur->key;
		}
	*out = res;
	return count;
}

static int pol_roles(sepol_policydb_t *sp, const char ***out)
{
	policydb_t *p = &sp->p;
	hashtab_t h = p->p_roles.table;
	unsigned int i;
	hashtab_ptr_t cur;
	int count = 0;
	const char **res = calloc(h->nel + 1, sizeof(char *));

	if (!res)
		return -1;
	for (i = 0; i < h->size; i++)
		for (cur = h->htable[i]; cur; cur = cur->next)
			res[count++] = cur->key;
	*out = res;
	return count;
}
*/
import "C"

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unsafe"

	"github.com/SELinuxProject/selinux/go/internal/selinux"
)

// Policy is a loaded binary policy.
type Policy struct {
	p    *C.sepol_policydb_t
	Path string
}

// Load reads a binary policy file.
func Load(path string) (*Policy, error) {
	cs := C.CString(path)
	defer C.free(unsafe.Pointer(cs))
	p, err := C.pol_load(cs)
	if p == nil {
		if err == nil {
			err = fmt.Errorf("cannot read %s", path)
		}
		return nil, err
	}
	return &Policy{p: p, Path: path}, nil
}

// Close frees the policy; p must not be used afterwards.
func (p *Policy) Close() {
	if p.p != nil {
		C.sepol_policydb_free(p.p)
		p.p = nil
	}
}

func goStrings(arr **C.char, n C.int) []string {
	if n <= 0 {
		C.free(unsafe.Pointer(arr))
		return nil
	}
	list := unsafe.Slice(arr, int(n))
	res := make([]string, int(n))
	for i, s := range list {
		res[i] = C.GoString(s)
	}
	C.free(unsafe.Pointer(arr))
	return res
}

// RealTypeName is sepolicy.get_real_type_name(): the name of the type
// an alias refers to, or name itself.
func (p *Policy) RealTypeName(name string) string {
	if name == "" {
		return name
	}
	cs := C.CString(name)
	defer C.free(unsafe.Pointer(cs))
	r := C.pol_real_type(p.p, cs)
	if r == nil {
		return name
	}
	return C.GoString(r)
}

// AttributeTypes returns the types that have the attribute name; ok is
// false if there is no such attribute.
func (p *Policy) AttributeTypes(name string) ([]string, bool) {
	cs := C.CString(name)
	defer C.free(unsafe.Pointer(cs))
	var arr **C.char
	n := C.pol_attr_types(p.p, cs, &arr)
	if n < 0 {
		return nil, false
	}
	return goStrings(arr, n), true
}

// PermissiveTypes lists the permissive types.
func (p *Policy) PermissiveTypes() []string {
	var arr **C.char
	n := C.pol_permissive(p.p, &arr)
	return goStrings(arr, n)
}

// Roles lists the roles.
func (p *Policy) Roles() []string {
	var arr **C.char
	n := C.pol_roles(p.p, &arr)
	return goStrings(arr, n)
}

// sortkey is sepolicy.policy_sortkey().
func sortedPolicies(paths []string) []string {
	key := func(path string) (int, string) {
		i := strings.LastIndex(path, "/policy.")
		if i < 0 {
			return 0, path
		}
		n, err := strconv.Atoi(path[i+len("/policy."):])
		if err != nil {
			return 0, path
		}
		return n, path
	}
	sort.SliceStable(paths, func(i, j int) bool {
		ni, pi := key(paths[i])
		nj, pj := key(paths[j])
		if ni != nj {
			return ni < nj
		}
		return pi < pj
	})
	return paths
}

// InstalledPolicyPath is sepolicy.get_installed_policy().
func InstalledPolicyPath() (string, bool) {
	matches, _ := filepath.Glob(globEscape(selinux.BinaryPolicyPath()) + ".*")
	if len(matches) == 0 {
		return "", false
	}
	m := sortedPolicies(matches)
	return m[len(m)-1], true
}

// StorePolicyPath is sepolicy.get_store_policy().
func StorePolicyPath(store string) (string, bool) {
	matches, _ := filepath.Glob(globEscape(selinux.Path()+store) + "/policy/policy.*")
	if len(matches) == 0 {
		return "", false
	}
	m := sortedPolicies(matches)
	return m[len(m)-1], true
}

func globEscape(s string) string {
	r := strings.NewReplacer(`*`, `\*`, `?`, `\?`, `[`, `\[`, `\`, `\\`)
	return r.Replace(s)
}
