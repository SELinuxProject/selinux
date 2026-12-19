// SPDX-License-Identifier: GPL-2.0-or-later

package seobject

/*
#include <stdlib.h>
#include <semanage/semanage.h>
*/
import "C"

import (
	"bufio"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"unsafe"

	"github.com/SELinuxProject/selinux/go/internal/argparse"
	"github.com/SELinuxProject/selinux/go/internal/pyexc"
	"github.com/SELinuxProject/selinux/go/internal/selinux"
)

var fileTypes = map[string]C.int{
	"":                 C.SEMANAGE_FCONTEXT_ALL,
	"all files":        C.SEMANAGE_FCONTEXT_ALL,
	"a":                C.SEMANAGE_FCONTEXT_ALL,
	"regular file":     C.SEMANAGE_FCONTEXT_REG,
	"--":               C.SEMANAGE_FCONTEXT_REG,
	"f":                C.SEMANAGE_FCONTEXT_REG,
	"-d":               C.SEMANAGE_FCONTEXT_DIR,
	"directory":        C.SEMANAGE_FCONTEXT_DIR,
	"d":                C.SEMANAGE_FCONTEXT_DIR,
	"-c":               C.SEMANAGE_FCONTEXT_CHAR,
	"character device": C.SEMANAGE_FCONTEXT_CHAR,
	"c":                C.SEMANAGE_FCONTEXT_CHAR,
	"-b":               C.SEMANAGE_FCONTEXT_BLOCK,
	"block device":     C.SEMANAGE_FCONTEXT_BLOCK,
	"b":                C.SEMANAGE_FCONTEXT_BLOCK,
	"-s":               C.SEMANAGE_FCONTEXT_SOCK,
	"socket":           C.SEMANAGE_FCONTEXT_SOCK,
	"s":                C.SEMANAGE_FCONTEXT_SOCK,
	"-l":               C.SEMANAGE_FCONTEXT_LINK,
	"l":                C.SEMANAGE_FCONTEXT_LINK,
	"symbolic link":    C.SEMANAGE_FCONTEXT_LINK,
	"p":                C.SEMANAGE_FCONTEXT_PIPE,
	"-p":               C.SEMANAGE_FCONTEXT_PIPE,
	"named pipe":       C.SEMANAGE_FCONTEXT_PIPE,
}

var fileTypeStrToOption = map[string]string{
	"all files":        "a",
	"regular file":     "f",
	"directory":        "d",
	"character device": "c",
	"block device":     "b",
	"socket":           "s",
	"symbolic link":    "l",
	"named pipe":       "p",
}

var ftypeToAudit = map[string]string{
	"": "any", "a": "any", "b": "block", "c": "char", "d": "dir",
	"f": "file", "l": "symlink", "p": "pipe", "s": "socket",
}

func keyError(key string) {
	panic(pyexc.New("KeyError", key))
}

func fileType(ftype string) C.int {
	t, ok := fileTypes[ftype]
	if !ok {
		keyError(ftype)
	}
	return t
}

func lookup(m map[string]string, key string) string {
	v, ok := m[key]
	if !ok {
		keyError(key)
	}
	return v
}

// orderedMap is a Python dict of strings (insertion ordered).
type orderedMap struct {
	keys []string
	vals map[string]string
}

func newOrderedMap() *orderedMap { return &orderedMap{vals: map[string]string{}} }

func (m *orderedMap) set(k, v string) {
	if _, ok := m.vals[k]; !ok {
		m.keys = append(m.keys, k)
	}
	m.vals[k] = v
}

func (m *orderedMap) has(k string) bool { _, ok := m.vals[k]; return ok }

func (m *orderedMap) pop(k string) {
	delete(m.vals, k)
	for i, key := range m.keys {
		if key == k {
			m.keys = append(m.keys[:i], m.keys[i+1:]...)
			return
		}
	}
}

func (m *orderedMap) len() int { return len(m.keys) }

// FcontextRecords is fcontextRecords.
type FcontextRecords struct {
	Records
	validTypes []string
	equiv      *orderedMap
	equivDist  *orderedMap
	equalInd   bool
}

func readSubs(path string, into *orderedMap) {
	f, err := selinux.PolicyOpen(path)
	if err != nil {
		return
	}
	defer f.Close()
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadString('\n')
		if line != "" {
			l := strings.TrimSpace(line)
			if l != "" && !strings.HasPrefix(l, "#") {
				fields := strings.Fields(l)
				switch {
				case len(fields) > 2:
					valueError("too many values to unpack (expected 2)")
				case len(fields) < 2:
					valueError("not enough values to unpack (expected 2, got %d)", len(fields))
				}
				into.set(fields[0], fields[1])
			}
		}
		if err != nil {
			if err != io.EOF {
				return
			}
			break
		}
	}
}

// NewFcontextRecords creates an fcontextRecords object.
func NewFcontextRecords(args *argparse.Namespace) *FcontextRecords {
	f := &FcontextRecords{}
	f.init(args)
	f.commitHook = f.fcommit
	f.validTypes = append(attributeTypes("file_type"), attributeTypes("device_node")...)
	f.equiv = newOrderedMap()
	f.equivDist = newOrderedMap()
	readSubs(selinux.FileContextSubsPath(), f.equiv)
	readSubs(selinux.FileContextSubsDistPath(), f.equivDist)
	return f
}

func (f *FcontextRecords) fcommit() {
	if f.equalInd {
		subsFile := selinux.FileContextSubsPath()
		tmpfile := subsFile + ".tmp"
		fd, err := os.OpenFile(tmpfile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
		if err != nil {
			pyexc.RaiseOSError(err)
		}
		w := bufio.NewWriter(fd)
		for _, target := range f.equiv.keys {
			// a write error is kept by w and returned by Flush()
			w.WriteString(target + " " + f.equiv.vals[target] + "\n")
		}
		if err := w.Flush(); err != nil {
			fd.Close()
			pyexc.RaiseOSError(err)
		}
		if err := fd.Close(); err != nil {
			pyexc.RaiseOSError(err)
		}
		// as in seobject.py, a failure to copy the mode is ignored
		if st, err := os.Stat(subsFile); err == nil {
			os.Chmod(tmpfile, st.Mode().Perm()|st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky))
		}
		if err := os.Rename(tmpfile, subsFile); err != nil {
			pyexc.RaiseOSError(err)
		}
		f.equalInd = false
	}
	f.baseCommit()
}

func lastChar(s string) byte {
	if s == "" {
		pyexc.Raise("IndexError", "string index out of range")
	}
	return s[len(s)-1]
}

// AddEqual adds an equivalence rule.
func (f *FcontextRecords) AddEqual(target, substitute string) {
	f.begin()
	if target != "/" && lastChar(target) == '/' {
		valueError(T("Target %s is not valid. Target is not allowed to end with '/'"), target)
	}
	if substitute != "/" && lastChar(substitute) == '/' {
		valueError(T("Substitute %s is not valid. Substitute is not allowed to end with '/'"), substitute)
	}
	if f.equiv.has(target) {
		print(sprintf(T("Equivalence class for %s already exists, modifying instead"), target))
		f.equiv.set(target, substitute)
		f.equalInd = true
		f.mylog.logChange(sprintf("resrc=fcontext op=modify-equal %s %s", encodeNV("sglob", target), encodeNV("tglob", substitute)))
		f.commit()
		return
	}
	f.validate(target)
	for _, fdict := range []*orderedMap{f.equiv, f.equivDist} {
		for _, i := range fdict.keys {
			if strings.HasPrefix(i, target+"/") {
				valueError(T("File spec %s conflicts with equivalency rule '%s %s'"), target, i, fdict.vals[i])
			}
		}
	}
	f.mylog.logChange(sprintf("resrc=fcontext op=add-equal %s %s", encodeNV("sglob", target), encodeNV("tglob", substitute)))
	f.equiv.set(target, substitute)
	f.equalInd = true
	f.commit()
}

// ModifyEqual modifies an equivalence rule.
func (f *FcontextRecords) ModifyEqual(target, substitute string) {
	f.begin()
	if !f.equiv.has(target) {
		valueError(T("Equivalence class for %s does not exist"), target)
	}
	f.equiv.set(target, substitute)
	f.equalInd = true
	f.mylog.logChange(sprintf("resrc=fcontext op=modify-equal %s %s", encodeNV("sglob", target), encodeNV("tglob", substitute)))
	f.commit()
}

func (f *FcontextRecords) createcon(target, seuser string) *C.semanage_context_t {
	var con *C.semanage_context_t
	if chk(C.semanage_context_create(f.sh, &con)) < 0 {
		valueError(T("Could not create context for %s"), target)
	}
	if seuser == "" {
		seuser = "system_u"
	}
	var a arena
	defer a.free()
	if chk(C.semanage_context_set_user(f.sh, con, a.s(seuser))) < 0 {
		valueError(T("Could not set user in file context for %s"), target)
	}
	if chk(C.semanage_context_set_role(f.sh, con, a.s("object_r"))) < 0 {
		valueError(T("Could not set role in file context for %s"), target)
	}
	if isMLS == 1 {
		if chk(C.semanage_context_set_mls(f.sh, con, a.s("s0"))) < 0 {
			valueError(T("Could not set mls fields in file context for %s"), target)
		}
	}
	return con
}

// pySub is re.sub(pattern, repl, s) for the plain paths used in
// equivalence rules.
func pySub(pattern, repl, s string) string {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return strings.ReplaceAll(s, pattern, repl)
	}
	return re.ReplaceAllLiteralString(s, repl)
}

func (f *FcontextRecords) validate(target string) {
	if target == "" || strings.Contains(target, "\n") {
		valueError(T("Invalid file specification"))
	}
	if strings.Contains(target, " ") {
		valueError(T("File specification can not include spaces"))
	}
	for _, fdict := range []*orderedMap{f.equiv, f.equivDist} {
		for _, i := range fdict.keys {
			if strings.HasPrefix(target, i+"/") {
				t := pySub(i, fdict.vals[i], target)
				valueError(T("File spec %s conflicts with equivalency rule '%s %s'; Try adding '%s' instead"), target, i, fdict.vals[i], t)
			}
		}
	}
}

func (f *FcontextRecords) fcKey(target string, ftype C.int, msg string) *C.semanage_fcontext_key_t {
	var a arena
	defer a.free()
	var k *C.semanage_fcontext_key_t
	if chk(C.semanage_fcontext_key_create(f.sh, a.s(target), ftype, &k)) < 0 {
		valueError(msg, target)
	}
	return k
}

func (f *FcontextRecords) add(target, typ, ftype, serange, seuser string) {
	f.validate(target)
	if isMLS == 1 {
		serange = untranslate(serange, true)
	}
	if typ == "" {
		valueError(T("SELinux Type is required"))
	}
	if typ != "<<none>>" {
		typ = realTypeName(typ)
		if !contains(f.validTypes, typ) {
			valueError(T("Type %s is invalid, must be a file or device type"), typ)
		}
	}
	k := f.fcKey(target, fileType(ftype), T("Could not create key for %s"))
	var fc *C.semanage_fcontext_t
	if chk(C.semanage_fcontext_create(f.sh, &fc)) < 0 {
		valueError(T("Could not create file context for %s"), target)
	}
	var a arena
	defer a.free()
	chk(C.semanage_fcontext_set_expr(f.sh, fc, a.s(target)))
	var con *C.semanage_context_t
	if typ != "<<none>>" {
		con = f.createcon(target, seuser)
		if chk(C.semanage_context_set_type(f.sh, con, a.s(typ))) < 0 {
			valueError(T("Could not set type in file context for %s"), target)
		}
		if isMLS == 1 && serange != "" {
			if chk(C.semanage_context_set_mls(f.sh, con, a.s(serange))) < 0 {
				valueError(T("Could not set mls fields in file context for %s"), target)
			}
		}
		if chk(C.semanage_fcontext_set_con(f.sh, fc, con)) < 0 {
			valueError(T("Could not set file context for %s"), target)
		}
	}
	C.semanage_fcontext_set_type(fc, fileType(ftype))
	if chk(C.semanage_fcontext_modify_local(f.sh, k, fc)) < 0 {
		valueError(T("Could not add file context for %s"), target)
	}
	if typ != "<<none>>" {
		C.semanage_context_free(con)
	}
	C.semanage_fcontext_key_free(k)
	C.semanage_fcontext_free(fc)
	if seuser == "" {
		seuser = "system_u"
	}
	f.mylog.logChange(sprintf("resrc=fcontext op=add %s ftype=%s tcontext=%s:%s:%s:%s", encodeNV("tglob", target), lookup(ftypeToAudit, ftype), seuser, "object_r", typ, serange))
}

// Add adds a file context (or modifies an existing one).
func (f *FcontextRecords) Add(target, typ, ftype, serange, seuser string) {
	f.begin()
	if f.exists(target, ftype) {
		print(sprintf(T("File context for %s already defined, modifying instead"), target))
		f.modify(target, typ, ftype, serange, seuser)
	} else {
		f.add(target, typ, ftype, serange, seuser)
	}
	f.commit()
}

func (f *FcontextRecords) exists(target, ftype string) bool {
	k := f.fcKey(target, fileType(ftype), T("Could not create key for %s"))
	var exists C.int
	if chk(C.semanage_fcontext_exists(f.sh, k, &exists)) < 0 {
		valueError(T("Could not check if file context for %s is defined"), target)
	}
	if exists == 0 {
		if chk(C.semanage_fcontext_exists_local(f.sh, k, &exists)) < 0 {
			valueError(T("Could not check if file context for %s is defined"), target)
		}
	}
	C.semanage_fcontext_key_free(k)
	return exists != 0
}

func (f *FcontextRecords) modify(target, setype, ftype, serange, seuser string) {
	if serange == "" && setype == "" && seuser == "" {
		valueError(T("Requires setype, serange or seuser"))
	}
	if setype != "" && setype != "<<none>>" {
		setype = realTypeName(setype)
		if !contains(f.validTypes, setype) {
			valueError(T("Type %s is invalid, must be a file or device type"), setype)
		}
	}
	f.validate(target)
	k := f.fcKey(target, fileType(ftype), T("Could not create a key for %s"))
	var exists C.int
	if chk(C.semanage_fcontext_exists(f.sh, k, &exists)) < 0 {
		valueError(T("Could not check if file context for %s is defined"), target)
	}
	var fc *C.semanage_fcontext_t
	// seobject.py turns the OSError of both queries into ValueError.
	queryFailed := func() {
		if r := recover(); r != nil {
			if e, ok := r.(*pyexc.Exception); ok && e.OSError {
				valueError(T("Could not query file context for %s"), target)
			}
			panic(r)
		}
	}
	if exists != 0 {
		func() {
			defer queryFailed()
			chk(C.semanage_fcontext_query(f.sh, k, &fc))
		}()
	} else {
		if chk(C.semanage_fcontext_exists_local(f.sh, k, &exists)) < 0 {
			valueError(T("Could not check if file context for %s is defined"), target)
		}
		if exists == 0 {
			valueError(T("File context for %s is not defined"), target)
		}
		func() {
			defer queryFailed()
			chk(C.semanage_fcontext_query_local(f.sh, k, &fc))
		}()
	}
	var a arena
	defer a.free()
	if setype != "<<none>>" {
		con := C.semanage_fcontext_get_con(fc)
		if con == nil {
			// semanage_fcontext_set_con() below stores a copy
			con = f.createcon(target, "system_u")
			defer C.semanage_context_free(con)
		}
		if isMLS == 1 && serange != "" {
			chk(C.semanage_context_set_mls(f.sh, con, a.s(untranslate(serange, true))))
		}
		if seuser != "" {
			chk(C.semanage_context_set_user(f.sh, con, a.s(seuser)))
		}
		if setype != "" {
			chk(C.semanage_context_set_type(f.sh, con, a.s(setype)))
		}
		if chk(C.semanage_fcontext_set_con(f.sh, fc, con)) < 0 {
			valueError(T("Could not set file context for %s"), target)
		}
	} else {
		if chk(C.semanage_fcontext_set_con(f.sh, fc, nil)) < 0 {
			valueError(T("Could not set file context for %s"), target)
		}
	}
	if chk(C.semanage_fcontext_modify_local(f.sh, k, fc)) < 0 {
		valueError(T("Could not modify file context for %s"), target)
	}
	C.semanage_fcontext_key_free(k)
	C.semanage_fcontext_free(fc)
	if seuser == "" {
		seuser = "system_u"
	}
	f.mylog.logChange(sprintf("resrc=fcontext op=modify %s ftype=%s tcontext=%s:%s:%s:%s", encodeNV("tglob", target), lookup(ftypeToAudit, ftype), seuser, "object_r", setype, serange))
}

// Modify modifies a file context.
func (f *FcontextRecords) Modify(target, setype, ftype, serange, seuser string) {
	f.begin()
	f.modify(target, setype, ftype, serange, seuser)
	f.commit()
}

type fcRec struct {
	expr, ftypeStr string
	con            *context
}

func (f *FcontextRecords) listRecs(which string) ([]fcRec, bool) {
	var recs **C.semanage_fcontext_t
	var n C.uint
	var rc C.int
	switch which {
	case "local":
		rc = chk(C.semanage_fcontext_list_local(f.sh, &recs, &n))
	case "homedirs":
		rc = chk(C.semanage_fcontext_list_homedirs(f.sh, &recs, &n))
	default:
		rc = chk(C.semanage_fcontext_list(f.sh, &recs, &n))
	}
	if rc < 0 {
		return nil, false
	}
	var res []fcRec
	if n > 0 {
		for _, r := range unsafe.Slice(recs, int(n)) {
			rec := fcRec{expr: goStr(C.semanage_fcontext_get_expr(r)),
				ftypeStr: goStr(C.semanage_fcontext_get_type_str(chk(C.semanage_fcontext_get_type(r))))}
			if con := C.semanage_fcontext_get_con(r); con != nil {
				c := readContext(con)
				rec.con = &c
			}
			res = append(res, rec)
			C.semanage_fcontext_free(r)
		}
	}
	C.free(unsafe.Pointer(recs))
	return res, true
}

// Deleteall deletes all local file contexts and equivalences.
func (f *FcontextRecords) Deleteall() {
	flist, ok := f.listRecs("local")
	if !ok {
		valueError(T("Could not list the file contexts"))
	}
	f.begin()
	for _, r := range flist {
		k := f.fcKey(r.expr, fileType(r.ftypeStr), T("Could not create a key for %s"))
		if chk(C.semanage_fcontext_del_local(f.sh, k)) < 0 {
			valueError(T("Could not delete the file context %s"), r.expr)
		}
		C.semanage_fcontext_key_free(k)
		f.mylog.logChange(sprintf("resrc=fcontext op=delete %s ftype=%s", encodeNV("tglob", r.expr), lookup(ftypeToAudit, lookup(fileTypeStrToOption, r.ftypeStr))))
	}
	f.equiv = newOrderedMap()
	f.equalInd = true
	f.commit()
}

func (f *FcontextRecords) delete(target, ftype string) {
	if f.equiv.has(target) {
		f.equiv.pop(target)
		f.equalInd = true
		f.mylog.logChange("resrc=fcontext op=delete-equal " + encodeNV("tglob", target))
		return
	}
	k := f.fcKey(target, fileType(ftype), T("Could not create a key for %s"))
	var exists C.int
	if chk(C.semanage_fcontext_exists_local(f.sh, k, &exists)) < 0 {
		valueError(T("Could not check if file context for %s is defined"), target)
	}
	if exists == 0 {
		if chk(C.semanage_fcontext_exists(f.sh, k, &exists)) < 0 {
			valueError(T("Could not check if file context for %s is defined"), target)
		}
		if exists != 0 {
			valueError(T("File context for %s is defined in policy, cannot be deleted"), target)
		}
		valueError(T("File context for %s is not defined"), target)
	}
	if chk(C.semanage_fcontext_del_local(f.sh, k)) < 0 {
		valueError(T("Could not delete file context for %s"), target)
	}
	C.semanage_fcontext_key_free(k)
	f.mylog.logChange(sprintf("resrc=fcontext op=delete %s ftype=%s", encodeNV("tglob", target), lookup(ftypeToAudit, ftype)))
}

// Delete deletes a file context or equivalence.
func (f *FcontextRecords) Delete(target, ftype string) {
	f.begin()
	f.delete(target, ftype)
	f.commit()
}

type fcKey struct{ expr, ftypeStr string }

func (f *FcontextRecords) getAll(local bool) (map[fcKey]*context, []fcKey) {
	var flist []fcRec
	if local {
		flist, _ = f.listRecs("local")
	} else {
		l, ok := f.listRecs("policy")
		if !ok {
			valueError(T("Could not list file contexts"))
		}
		h, ok := f.listRecs("homedirs")
		if !ok {
			valueError(T("Could not list file contexts for home directories"))
		}
		lo, ok := f.listRecs("local")
		if !ok {
			valueError(T("Could not list local file contexts"))
		}
		flist = append(append(l, h...), lo...)
	}
	d := map[fcKey]*context{}
	var keys []fcKey
	for _, r := range flist {
		k := fcKey{r.expr, r.ftypeStr}
		if _, ok := d[k]; !ok {
			keys = append(keys, k)
		}
		d[k] = r.con
	}
	return d, keys
}

// Customized returns the local file contexts and equivalences as add
// commands.
func (f *FcontextRecords) Customized() []string {
	var l []string
	d, keys := f.getAll(true)
	for _, k := range keys {
		c := d[k]
		if c == nil {
			continue
		}
		if c.mls != "" {
			l = append(l, sprintf("-a -f %s -t %s -r '%s' '%s'", lookup(fileTypeStrToOption, k.ftypeStr), c.typ, c.mls, k.expr))
		} else {
			l = append(l, sprintf("-a -f %s -t %s '%s'", lookup(fileTypeStrToOption, k.ftypeStr), c.typ, k.expr))
		}
	}
	for _, target := range f.equiv.keys {
		l = append(l, sprintf("-a -e %s %s", f.equiv.vals[target], target))
	}
	return l
}

// List prints the file contexts and equivalences.
func (f *FcontextRecords) List(heading, locallist bool) {
	d, keys := f.getAll(locallist)
	if len(d) != 0 {
		if heading {
			print(sprintf("%-50s %-18s %s\n", T("SELinux fcontext"), T("type"), T("Context")))
		}
		// local customizations are evaluated in the order they were
		// added in, so they are not sorted
		if !locallist {
			sort.Slice(keys, func(i, j int) bool {
				if keys[i].expr != keys[j].expr {
					return keys[i].expr < keys[j].expr
				}
				return keys[i].ftypeStr < keys[j].ftypeStr
			})
		}
		for _, k := range keys {
			c := d[k]
			if c != nil {
				if isMLS != 0 {
					print(sprintf("%-50s %-18s %s:%s:%s:%s ", k.expr, k.ftypeStr, c.user, c.role, c.typ, translate(c.mls, false)))
				} else {
					print(sprintf("%-50s %-18s %s:%s:%s ", k.expr, k.ftypeStr, c.user, c.role, c.typ))
				}
			} else {
				print(sprintf("%-50s %-18s <<None>>", k.expr, k.ftypeStr))
			}
		}
	}
	if f.equivDist.len() > 0 && !locallist {
		if heading {
			print(T("\nSELinux Distribution fcontext Equivalence \n"))
		}
		for _, target := range f.equivDist.keys {
			print(target + " = " + f.equivDist.vals[target])
		}
	}
	if f.equiv.len() > 0 {
		if heading {
			print(T("\nSELinux Local fcontext Equivalence \n"))
		}
		for _, target := range f.equiv.keys {
			print(target + " = " + f.equiv.vals[target])
		}
	}
}
