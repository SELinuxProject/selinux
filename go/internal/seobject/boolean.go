// SPDX-License-Identifier: GPL-2.0-or-later

package seobject

/*
#include <stdlib.h>
#include <semanage/semanage.h>
*/
import "C"

import (
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"io"
	"os"
	"strings"
	"unsafe"

	"github.com/SELinuxProject/selinux/go/internal/argparse"
	"github.com/SELinuxProject/selinux/go/internal/selinux"
)

// ---------------------------------------------------------------------
// Boolean descriptions from policy.xml (sepolicy.gen_bool_dict())

const policyXMLPath = "/usr/share/selinux/devel/policy.xml"

type xmlNode struct {
	name     string
	attrs    map[string]string
	text     string
	textDone bool
	children []*xmlNode
}

func (n *xmlNode) findAll(name string) []*xmlNode {
	var r []*xmlNode
	for _, c := range n.children {
		if c.name == name {
			r = append(r, c)
		}
	}
	return r
}

func (n *xmlNode) find(name string) *xmlNode {
	for _, c := range n.children {
		if c.name == name {
			return c
		}
	}
	return nil
}

func parseXML(data []byte) (*xmlNode, error) {
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = false
	var stack []*xmlNode
	var root *xmlNode
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &xmlNode{name: t.Name.Local, attrs: map[string]string{}}
			for _, a := range t.Attr {
				n.attrs[a.Name.Local] = a.Value
			}
			if len(stack) > 0 {
				p := stack[len(stack)-1]
				p.textDone = true
				p.children = append(p.children, n)
			} else {
				root = n
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if len(stack) > 0 {
				p := stack[len(stack)-1]
				if !p.textDone {
					p.text += string(t)
				}
			}
		}
	}
	if root == nil {
		return nil, io.ErrUnexpectedEOF
	}
	return root, nil
}

type boolInfo struct{ module, dftval, desc string }

var boolDict map[string]boolInfo

func readPolicyXML(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if gz, err := gzip.NewReader(f); err == nil {
		if data, err := io.ReadAll(gz); err == nil {
			return data, nil
		}
	}
	return os.ReadFile(path)
}

func genBoolDict() map[string]boolInfo {
	// sepolicy.gen_bool_dict() tests "if booleans_dict:" and so reads
	// a missing or empty policy.xml again for every boolean; reading
	// it once gives the same result.
	if boolDict != nil {
		return boolDict
	}
	boolDict = map[string]boolInfo{}
	data, err := readPolicyXML(policyXMLPath)
	if err != nil {
		return boolDict
	}
	tree, err := parseXML(data)
	if err != nil {
		return boolDict
	}
	desc := func(b *xmlNode) string {
		text := ""
		if d := b.find("desc"); d != nil {
			if p := d.find("p"); p != nil {
				text = p.text
			}
		}
		return strings.ReplaceAll(strings.Trim(text, "\n"), "\n", " ")
	}
	for _, l := range tree.findAll("layer") {
		for _, m := range l.findAll("module") {
			for _, b := range m.findAll("tunable") {
				boolDict[b.attrs["name"]] = boolInfo{m.attrs["name"], b.attrs["dftval"], desc(b)}
			}
			for _, b := range m.findAll("bool") {
				boolDict[b.attrs["name"]] = boolInfo{m.attrs["name"], b.attrs["dftval"], desc(b)}
			}
		}
		for _, i := range tree.findAll("bool") {
			boolDict[i.attrs["name"]] = boolInfo{"global", i.attrs["dftval"], desc(i)}
		}
	}
	for _, i := range tree.findAll("tunable") {
		boolDict[i.attrs["name"]] = boolInfo{"global", i.attrs["dftval"], desc(i)}
	}
	return boolDict
}

func booleanDesc(name string) string {
	if b, ok := genBoolDict()[name]; ok {
		return T(b.desc)
	}
	parts := strings.Split(name, "_")
	return fmtNamed(T("Allow {subject} to {rest}"), "subject", parts[0], "rest", strings.Join(parts[1:], " "))
}

// ---------------------------------------------------------------------
// booleanRecords

// BooleanRecords is booleanRecords.
type BooleanRecords struct {
	Records
	currentBooleans []string
	modifyLocal     bool
}

var boolValues = []struct {
	key string
	val C.int
}{{"TRUE", 1}, {"FALSE", 0}, {"ON", 1}, {"OFF", 0}, {"1", 1}, {"0", 0}}

// NewBooleanRecords creates a booleanRecords object.
func NewBooleanRecords(args *argparse.Namespace) *BooleanRecords {
	b := &BooleanRecords{}
	b.init(args)
	ptype := ""
	hasPtype := false
	if names, ok := selinux.BooleanNames(); ok {
		var err error
		ptype, err = selinux.GetPolicyType()
		if err == nil {
			b.currentBooleans = names
			hasPtype = true
		}
	}
	b.modifyLocal = b.store == "" || (hasPtype && b.store == ptype)
	return b
}

func (b *BooleanRecords) boolKey(name string) *C.semanage_bool_key_t {
	var a arena
	defer a.free()
	var k *C.semanage_bool_key_t
	if chk(C.semanage_bool_key_create(b.sh, a.s(name), &k)) < 0 {
		valueError(T("Could not create a key for %s"), name)
	}
	return k
}

func (b *BooleanRecords) mod(name, value string) {
	name = selinux.BooleanSub(name)
	k := b.boolKey(name)
	var exists C.int
	if chk(C.semanage_bool_exists(b.sh, k, &exists)) < 0 {
		valueError(T("Could not check if boolean %s is defined"), name)
	}
	if exists == 0 {
		valueError(T("Boolean %s is not defined"), name)
	}
	var rec *C.semanage_bool_t
	if chk(C.semanage_bool_query(b.sh, k, &rec)) < 0 {
		valueError(T("Could not query file context %s"), name)
	}
	found := false
	for _, v := range boolValues {
		if v.key == strings.ToUpper(value) {
			C.semanage_bool_set_value(rec, v.val)
			found = true
			break
		}
	}
	if !found {
		keys := make([]string, len(boolValues))
		for i, v := range boolValues {
			keys[i] = v.key
		}
		valueError(T("You must specify one of the following values: %s"), strings.Join(keys, ", "))
	}
	if b.modifyLocal && contains(b.currentBooleans, name) {
		if chk(C.semanage_bool_set_active(b.sh, k, rec)) < 0 {
			valueError(T("Could not set active value of boolean %s"), name)
		}
	}
	if chk(C.semanage_bool_modify_local(b.sh, k, rec)) < 0 {
		valueError(T("Could not modify boolean %s"), name)
	}
	C.semanage_bool_key_free(k)
	C.semanage_bool_free(rec)
}

// Modify sets the value of a boolean.
func (b *BooleanRecords) Modify(name, value string) {
	b.begin()
	b.mod(name, value)
	b.commit()
}

func (b *BooleanRecords) delete(name string) {
	name = selinux.BooleanSub(name)
	k := b.boolKey(name)
	var exists C.int
	if chk(C.semanage_bool_exists(b.sh, k, &exists)) < 0 {
		valueError(T("Could not check if boolean %s is defined"), name)
	}
	if exists == 0 {
		valueError(T("Boolean %s is not defined"), name)
	}
	if chk(C.semanage_bool_exists_local(b.sh, k, &exists)) < 0 {
		valueError(T("Could not check if boolean %s is defined"), name)
	}
	if exists == 0 {
		valueError(T("Boolean %s is defined in policy, cannot be deleted"), name)
	}
	if chk(C.semanage_bool_del_local(b.sh, k)) < 0 {
		valueError(T("Could not delete boolean %s"), name)
	}
	C.semanage_bool_key_free(k)
}

// resetValue sets the active value of a boolean to its default; it must
// run in a new transaction after the local customization was removed.
func (b *BooleanRecords) resetValue(name string) {
	name = selinux.BooleanSub(name)
	k := b.boolKey(name)
	var rec *C.semanage_bool_t
	if chk(C.semanage_bool_query(b.sh, k, &rec)) < 0 {
		valueError(T("Could not query boolean %s"), name)
	}
	C.semanage_bool_set_value(rec, chk(C.semanage_bool_get_value(rec)))
	if chk(C.semanage_bool_set_active(b.sh, k, rec)) < 0 {
		valueError(T("Could not set active value of boolean %s"), name)
	}
	C.semanage_bool_key_free(k)
	C.semanage_bool_free(rec)
}

type boolRec struct {
	name  string
	value int
}

func (b *BooleanRecords) list(local bool) []boolRec {
	var recs **C.semanage_bool_t
	var n C.uint
	var rc C.int
	if local {
		rc = chk(C.semanage_bool_list_local(b.sh, &recs, &n))
	} else {
		rc = chk(C.semanage_bool_list(b.sh, &recs, &n))
	}
	if rc < 0 {
		valueError(T("Could not list booleans"))
	}
	var res []boolRec
	if n > 0 {
		for _, r := range unsafe.Slice(recs, int(n)) {
			res = append(res, boolRec{goStr(C.semanage_bool_get_name(r)), int(chk(C.semanage_bool_get_value(r)))})
			C.semanage_bool_free(r)
		}
	}
	C.free(unsafe.Pointer(recs))
	return res
}

// Deleteall deletes all local boolean customizations and resets the
// booleans to their default values.
func (b *BooleanRecords) Deleteall() {
	var deleted []string
	blist := b.list(true)
	b.begin()
	for _, r := range blist {
		deleted = append(deleted, r.name)
		b.delete(r.name)
	}
	b.commit()
	b.begin()
	for _, name := range deleted {
		b.resetValue(name)
	}
	b.commit()
}

func (b *BooleanRecords) getAll(local bool) map[string][3]int {
	d := map[string][3]int{}
	for _, r := range b.list(local) {
		v := [3]int{r.value, r.value, r.value}
		if b.modifyLocal && contains(b.currentBooleans, r.name) {
			var err error
			v[1], err = selinux.BooleanPending(r.name)
			oschk(err)
			v[2], err = selinux.BooleanActive(r.name)
			oschk(err)
		}
		d[r.name] = v
	}
	return d
}

// Customized returns the local boolean settings as modify commands.
func (b *BooleanRecords) Customized() []string {
	var l []string
	d := b.getAll(true)
	for _, k := range sortedKeys(d) {
		l = append(l, sprintf("-m -%d %s", d[k][2], k))
	}
	return l
}

// List prints the booleans with their state, default and description.
func (b *BooleanRecords) List(heading, locallist bool) {
	onOff := [2]string{T("off"), T("on")}
	d := b.getAll(locallist)
	if len(d) == 0 {
		return
	}
	if heading {
		print(sprintf("%-30s %s  %s %s\n", T("SELinux boolean"), T("State"), T("Default"), T("Description")))
	}
	for _, k := range sortedKeys(d) {
		v := d[k]
		print(sprintf("%-30s (%-5s,%5s)  %s", k, pyIndex(onOff, v[2]), pyIndex(onOff, v[0]), booleanDesc(selinux.BooleanSub(k))))
	}
}
