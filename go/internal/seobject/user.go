// SPDX-License-Identifier: GPL-2.0-or-later

package seobject

/*
#include <stdlib.h>
#include <semanage/semanage.h>
*/
import "C"

import (
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"unsafe"

	"github.com/SELinuxProject/selinux/go/internal/argparse"
	"github.com/SELinuxProject/selinux/go/internal/pyexc"
	"github.com/SELinuxProject/selinux/go/internal/selinux"
)

// ---------------------------------------------------------------------
// seluserRecords

// SeluserRecords is seluserRecords.
type SeluserRecords struct{ Records }

// NewSeluserRecords creates a seluserRecords object.
func NewSeluserRecords(args *argparse.Namespace) *SeluserRecords {
	u := &SeluserRecords{}
	u.init(args)
	return u
}

func userRoles(sh *C.semanage_handle_t, u *C.semanage_user_t) ([]string, int) {
	var roles **C.char
	var n C.uint
	rc := chk(C.semanage_user_get_roles(sh, u, &roles, &n))
	if rc < 0 {
		return nil, int(rc)
	}
	var res []string
	if n > 0 {
		for _, r := range unsafe.Slice(roles, int(n)) {
			res = append(res, goStr(r))
		}
	}
	C.free(unsafe.Pointer(roles))
	return res, int(rc)
}

func (s *SeluserRecords) userKey(name string) *C.semanage_user_key_t {
	var a arena
	defer a.free()
	var k *C.semanage_user_key_t
	if chk(C.semanage_user_key_create(s.sh, a.s(name), &k)) < 0 {
		valueError(T("Could not create a key for %s"), name)
	}
	return k
}

// get returns the MLS range and roles of an SELinux user.
func (s *SeluserRecords) get(name string) (string, []string) {
	k := s.userKey(name)
	var exists C.int
	if chk(C.semanage_user_exists(s.sh, k, &exists)) < 0 {
		valueError(T("Could not check if SELinux user %s is defined"), name)
	}
	var u *C.semanage_user_t
	if chk(C.semanage_user_query(s.sh, k, &u)) < 0 {
		valueError(T("Could not query user for %s"), name)
	}
	serange := goStr(C.semanage_user_get_mlsrange(u))
	roles, _ := userRoles(s.sh, u)
	C.semanage_user_key_free(k)
	C.semanage_user_free(u)
	return serange, roles
}

func (s *SeluserRecords) add(name string, roles []string, selevel, serange, prefix string) {
	if isMLS == 1 {
		if serange == "" {
			serange = "s0"
		} else {
			serange = untranslate(serange, true)
		}
		if selevel == "" {
			selevel = "s0"
		} else {
			selevel = untranslate(selevel, true)
		}
	}
	if len(roles) < 1 {
		valueError(T("You must add at least one role for %s"), name)
	}
	k := s.userKey(name)
	var a arena
	defer a.free()
	var u *C.semanage_user_t
	if chk(C.semanage_user_create(s.sh, &u)) < 0 {
		valueError(T("Could not create SELinux user for %s"), name)
	}
	if chk(C.semanage_user_set_name(s.sh, u, a.s(name))) < 0 {
		valueError(T("Could not set name for %s"), name)
	}
	r := ""
	for _, r = range roles {
		if chk(C.semanage_user_add_role(s.sh, u, a.s(r))) < 0 {
			valueError(fmtNamed(T("Could not add role {role} for {name}"), "role", r, "name", name))
		}
	}
	if isMLS == 1 {
		if chk(C.semanage_user_set_mlsrange(s.sh, u, a.s(serange))) < 0 {
			valueError(T("Could not set MLS range for %s"), name)
		}
		if chk(C.semanage_user_set_mlslevel(s.sh, u, a.s(selevel))) < 0 {
			valueError(T("Could not set MLS level for %s"), name)
		}
	}
	if chk(C.semanage_user_set_prefix(s.sh, u, a.s(prefix))) < 0 {
		valueError(fmtNamed(T("Could not add prefix {prefix} for {role}"), "role", r, "prefix", prefix))
	}
	var key *C.semanage_user_key_t
	if chk(C.semanage_user_key_extract(s.sh, u, &key)) < 0 {
		valueError(T("Could not extract key for %s"), name)
	}
	C.semanage_user_key_free(key)
	if chk(C.semanage_user_modify_local(s.sh, k, u)) < 0 {
		valueError(T("Could not add SELinux user %s"), name)
	}
	C.semanage_user_key_free(k)
	C.semanage_user_free(u)
	s.mylog.log("seuser", "", name, strings.Join(roles, ","), serange, "", "", "")
}

// withFailureLog runs f and logs a failure if it raises.
func (s *SeluserRecords) withFailureLog(f func()) {
	defer func() {
		if e := recover(); e != nil {
			if _, ok := e.(error); ok {
				s.mylog.commit(0)
			}
			panic(e)
		}
	}()
	f()
}

// Add adds an SELinux user (or modifies an existing one).
func (s *SeluserRecords) Add(name string, roles []string, selevel, serange, prefix string) {
	s.withFailureLog(func() {
		s.begin()
		if s.exists(name) {
			print(sprintf(T("SELinux user %s is already defined, modifying instead"), name))
			s.modify(name, roles, selevel, serange, prefix)
		} else {
			s.add(name, roles, selevel, serange, prefix)
		}
		s.commit()
	})
}

func (s *SeluserRecords) exists(name string) bool {
	k := s.userKey(name)
	var exists C.int
	if chk(C.semanage_user_exists(s.sh, k, &exists)) < 0 {
		valueError(T("Could not check if SELinux user %s is defined"), name)
	}
	C.semanage_user_key_free(k)
	return exists != 0
}

func (s *SeluserRecords) modify(name string, roles []string, selevel, serange, prefix string) {
	oldserole := ""
	newroles := strings.Join(roles, " ")
	if prefix == "" && len(roles) == 0 && serange == "" && selevel == "" {
		if isMLS == 1 {
			valueError(T("Requires prefix, roles, level or range"))
		}
		valueError(T("Requires prefix or roles"))
	}
	k := s.userKey(name)
	var exists C.int
	if chk(C.semanage_user_exists(s.sh, k, &exists)) < 0 {
		valueError(T("Could not check if SELinux user %s is defined"), name)
	}
	if exists == 0 {
		valueError(T("SELinux user %s is not defined"), name)
	}
	var u *C.semanage_user_t
	if chk(C.semanage_user_query(s.sh, k, &u)) < 0 {
		valueError(T("Could not query user for %s"), name)
	}
	oldserange := goStr(C.semanage_user_get_mlsrange(u))
	rlist, rc := userRoles(s.sh, u)
	if rc >= 0 {
		oldserole = strings.Join(rlist, " ")
	}
	var a arena
	defer a.free()
	if isMLS == 1 && serange != "" {
		chk(C.semanage_user_set_mlsrange(s.sh, u, a.s(untranslate(serange, true))))
	}
	if isMLS == 1 && selevel != "" {
		chk(C.semanage_user_set_mlslevel(s.sh, u, a.s(untranslate(selevel, true))))
	}
	if prefix != "" {
		chk(C.semanage_user_set_prefix(s.sh, u, a.s(prefix)))
	}
	if len(roles) != 0 {
		for _, r := range rlist {
			if !contains(roles, r) {
				C.semanage_user_del_role(u, a.s(r))
			}
		}
		for _, r := range roles {
			if !contains(rlist, r) {
				chk(C.semanage_user_add_role(s.sh, u, a.s(r)))
			}
		}
	}
	if chk(C.semanage_user_modify_local(s.sh, k, u)) < 0 {
		valueError(T("Could not modify SELinux user %s"), name)
	}
	C.semanage_user_key_free(k)
	C.semanage_user_free(u)
	role := strings.Join(strings.Fields(newroles), ",")
	oldserole = strings.Join(strings.Fields(oldserole), ",")
	s.mylog.log("seuser", "", name, role, serange, name, oldserole, oldserange)
}

// Modify modifies an SELinux user.
func (s *SeluserRecords) Modify(name string, roles []string, selevel, serange, prefix string) {
	s.withFailureLog(func() {
		s.begin()
		s.modify(name, roles, selevel, serange, prefix)
		s.commit()
	})
}

func (s *SeluserRecords) delete(name string) {
	k := s.userKey(name)
	var exists C.int
	if chk(C.semanage_user_exists(s.sh, k, &exists)) < 0 {
		valueError(T("Could not check if SELinux user %s is defined"), name)
	}
	if exists == 0 {
		valueError(T("SELinux user %s is not defined"), name)
	}
	if chk(C.semanage_user_exists_local(s.sh, k, &exists)) < 0 {
		valueError(T("Could not check if SELinux user %s is defined"), name)
	}
	if exists == 0 {
		valueError(T("SELinux user %s is defined in policy, cannot be deleted"), name)
	}
	var u *C.semanage_user_t
	if chk(C.semanage_user_query(s.sh, k, &u)) < 0 {
		valueError(T("Could not query user for %s"), name)
	}
	oldserange := goStr(C.semanage_user_get_mlsrange(u))
	rlist, _ := userRoles(s.sh, u)
	oldserole := strings.Join(rlist, ",")
	if chk(C.semanage_user_del_local(s.sh, k)) < 0 {
		valueError(T("Could not delete SELinux user %s"), name)
	}
	C.semanage_user_key_free(k)
	C.semanage_user_free(u)
	s.mylog.logRemove("seuser", "", "", "", "", name, oldserole, oldserange)
}

// Delete deletes an SELinux user.
func (s *SeluserRecords) Delete(name string) {
	s.withFailureLog(func() {
		s.begin()
		s.delete(name)
		s.commit()
	})
}

type userRec struct {
	name, prefix, level, srange, roles string
}

func (s *SeluserRecords) list(local bool) []userRec {
	var recs **C.semanage_user_t
	var n C.uint
	var rc C.int
	if local {
		rc = chk(C.semanage_user_list_local(s.sh, &recs, &n))
	} else {
		rc = chk(C.semanage_user_list(s.sh, &recs, &n))
	}
	if rc < 0 {
		valueError(T("Could not list SELinux users"))
	}
	var res []userRec
	if n > 0 {
		for _, u := range unsafe.Slice(recs, int(n)) {
			name := goStr(C.semanage_user_get_name(u))
			rlist, rc := userRoles(s.sh, u)
			if rc < 0 {
				valueError(T("Could not list roles for user %s"), name)
			}
			res = append(res, userRec{name, goStr(C.semanage_user_get_prefix(u)), goStr(C.semanage_user_get_mlslevel(u)),
				goStr(C.semanage_user_get_mlsrange(u)), strings.Join(rlist, " ")})
			C.semanage_user_free(u)
		}
	}
	C.free(unsafe.Pointer(recs))
	return res
}

// Deleteall deletes all local SELinux users.
func (s *SeluserRecords) Deleteall() {
	var recs **C.semanage_user_t
	var n C.uint
	if chk(C.semanage_user_list_local(s.sh, &recs, &n)) < 0 {
		valueError(T("Could not list login mappings"))
	}
	var names []string
	if n > 0 {
		for _, u := range unsafe.Slice(recs, int(n)) {
			names = append(names, goStr(C.semanage_user_get_name(u)))
			C.semanage_user_free(u)
		}
	}
	C.free(unsafe.Pointer(recs))
	s.withFailureLog(func() {
		s.begin()
		for _, name := range names {
			s.delete(name)
		}
		s.commit()
	})
}

func (s *SeluserRecords) getAll(local bool) map[string]userRec {
	d := map[string]userRec{}
	for _, u := range s.list(local) {
		d[u.name] = u
	}
	return d
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Customized returns the local SELinux users as add commands.
func (s *SeluserRecords) Customized() []string {
	var l []string
	d := s.getAll(true)
	for _, k := range sortedKeys(d) {
		u := d[k]
		popt := ""
		if u.prefix != "" && u.prefix != "user" {
			popt = "-P " + u.prefix + " "
		}
		if u.level != "" || u.srange != "" {
			l = append(l, sprintf("-a %s-L %s -r %s -R '%s' %s", popt, u.level, u.srange, u.roles, k))
		} else {
			l = append(l, sprintf("-a %s-R '%s' %s", popt, u.roles, k))
		}
	}
	return l
}

// List prints the SELinux users.
func (s *SeluserRecords) List(heading, locallist bool) {
	d := s.getAll(locallist)
	if len(d) == 0 {
		return
	}
	keys := sortedKeys(d)
	if isMLS == 1 {
		if heading {
			print(sprintf("\n%-15s %-10s %-10s %-30s", "", T("Labeling"), T("MLS/"), T("MLS/")))
			print(sprintf("%-15s %-10s %-10s %-30s %s\n", T("SELinux User"), T("Prefix"), T("MCS Level"), T("MCS Range"), T("SELinux Roles")))
		}
		for _, k := range keys {
			u := d[k]
			print(sprintf("%-15s %-10s %-10s %-30s %s", k, u.prefix, translate(u.level, true), translate(u.srange, true), u.roles))
		}
	} else {
		if heading {
			print(sprintf("%-15s %s\n", T("SELinux User"), T("SELinux Roles")))
		}
		for _, k := range keys {
			print(sprintf("%-15s %s", k, d[k].roles))
		}
	}
}

// ---------------------------------------------------------------------
// loginRecords

// LoginRecords is loginRecords.
type LoginRecords struct {
	Records
	oldsename, oldserange string
	sename, serange       string
	loginsPath            string
}

// NewLoginRecords creates a loginRecords object.
func NewLoginRecords(args *argparse.Namespace) *LoginRecords {
	l := &LoginRecords{}
	l.init(args)
	return l
}

func (l *LoginRecords) seuserKey(name string) *C.semanage_seuser_key_t {
	var a arena
	defer a.free()
	var k *C.semanage_seuser_key_t
	if chk(C.semanage_seuser_key_create(l.sh, a.s(name), &k)) < 0 {
		valueError(T("Could not create a key for %s"), name)
	}
	return k
}

func (l *LoginRecords) add(name, sename, serange string) {
	l.oldsename, l.oldserange = getseuserbyname(name)
	if sename == "" {
		sename = "user_u"
	}
	userrec := NewSeluserRecords(l.args)
	userrec.get(l.oldsename)
	rng, _ := userrec.get(sename)
	if isMLS == 1 {
		if serange != "" {
			serange = untranslate(serange, true)
		} else {
			serange = rng
		}
	}
	k := l.seuserKey(name)
	if strings.HasPrefix(name, "%") {
		if _, err := user.LookupGroup(name[1:]); err != nil {
			valueError(T("Linux Group %s does not exist"), name[1:])
		}
	} else {
		if _, err := user.Lookup(name); err != nil {
			valueError(T("Linux User %s does not exist"), name)
		}
	}
	var a arena
	defer a.free()
	var u *C.semanage_seuser_t
	if chk(C.semanage_seuser_create(l.sh, &u)) < 0 {
		valueError(T("Could not create login mapping for %s"), name)
	}
	if chk(C.semanage_seuser_set_name(l.sh, u, a.s(name))) < 0 {
		valueError(T("Could not set name for %s"), name)
	}
	if isMLS == 1 && serange != "" {
		if chk(C.semanage_seuser_set_mlsrange(l.sh, u, a.s(serange))) < 0 {
			valueError(T("Could not set MLS range for %s"), name)
		}
	}
	if chk(C.semanage_seuser_set_sename(l.sh, u, a.s(sename))) < 0 {
		valueError(T("Could not set SELinux user for %s"), name)
	}
	if chk(C.semanage_seuser_modify_local(l.sh, k, u)) < 0 {
		valueError(T("Could not add login mapping for %s"), name)
	}
	C.semanage_seuser_key_free(k)
	C.semanage_seuser_free(u)
}

// Add adds a login mapping (or modifies an existing one).
func (l *LoginRecords) Add(name, sename, serange string) {
	l.begin()
	if l.exists(name) {
		print(sprintf(T("Login mapping for %s is already defined, modifying instead"), name))
		l.modify(name, sename, serange)
	} else {
		l.add(name, sename, serange)
	}
	l.commit()
}

func (l *LoginRecords) exists(name string) bool {
	k := l.seuserKey(name)
	var exists C.int
	if chk(C.semanage_seuser_exists(l.sh, k, &exists)) < 0 {
		valueError(T("Could not check if login mapping for %s is defined"), name)
	}
	C.semanage_seuser_key_free(k)
	return exists != 0
}

func (l *LoginRecords) modify(name, sename, serange string) {
	l.oldsename, l.oldserange = getseuserbyname(name)
	if sename == "" && serange == "" {
		valueError(T("Requires seuser or serange"))
	}
	userrec := NewSeluserRecords(l.args)
	rng, _ := userrec.get(l.oldsename)
	if sename != "" {
		rng, _ = userrec.get(sename)
	}
	if serange != "" {
		l.serange = serange
	} else {
		l.serange = rng
	}
	k := l.seuserKey(name)
	var exists C.int
	if chk(C.semanage_seuser_exists(l.sh, k, &exists)) < 0 {
		valueError(T("Could not check if login mapping for %s is defined"), name)
	}
	if exists == 0 {
		valueError(T("Login mapping for %s is not defined"), name)
	}
	var u *C.semanage_seuser_t
	if chk(C.semanage_seuser_query(l.sh, k, &u)) < 0 {
		valueError(T("Could not query seuser for %s"), name)
	}
	l.oldserange = goStr(C.semanage_seuser_get_mlsrange(u))
	l.oldsename = goStr(C.semanage_seuser_get_sename(u))
	var a arena
	defer a.free()
	if isMLS == 1 && serange != "" {
		chk(C.semanage_seuser_set_mlsrange(l.sh, u, a.s(untranslate(serange, true))))
	}
	if sename != "" {
		chk(C.semanage_seuser_set_sename(l.sh, u, a.s(sename)))
		l.sename = sename
	} else {
		l.sename = l.oldsename
	}
	if chk(C.semanage_seuser_modify_local(l.sh, k, u)) < 0 {
		valueError(T("Could not modify login mapping for %s"), name)
	}
	C.semanage_seuser_key_free(k)
	C.semanage_seuser_free(u)
}

// Modify modifies a login mapping.
func (l *LoginRecords) Modify(name, sename, serange string) {
	l.begin()
	l.modify(name, sename, serange)
	l.commit()
}

func (l *LoginRecords) delete(name string) {
	l.oldsename, l.oldserange = getseuserbyname(name)
	userrec := NewSeluserRecords(l.args)
	userrec.get(l.oldsename)
	k := l.seuserKey(name)
	var exists C.int
	if chk(C.semanage_seuser_exists(l.sh, k, &exists)) < 0 {
		valueError(T("Could not check if login mapping for %s is defined"), name)
	}
	if exists == 0 {
		valueError(T("Login mapping for %s is not defined"), name)
	}
	if chk(C.semanage_seuser_exists_local(l.sh, k, &exists)) < 0 {
		valueError(T("Could not check if login mapping for %s is defined"), name)
	}
	if exists == 0 {
		valueError(T("Login mapping for %s is defined in policy, cannot be deleted"), name)
	}
	if chk(C.semanage_seuser_del_local(l.sh, k)) < 0 {
		valueError(T("Could not delete login mapping for %s"), name)
	}
	C.semanage_seuser_key_free(k)
	l.sename, l.serange = getseuserbyname("__default__")
	userrec.get(l.sename)
}

// Delete deletes a login mapping.
func (l *LoginRecords) Delete(name string) {
	l.begin()
	l.delete(name)
	l.commit()
}

type seuserRec struct{ name, sename, mlsrange string }

func (l *LoginRecords) list(local bool, errmsg string) []seuserRec {
	var recs **C.semanage_seuser_t
	var n C.uint
	var rc C.int
	if local {
		rc = chk(C.semanage_seuser_list_local(l.sh, &recs, &n))
	} else {
		rc = chk(C.semanage_seuser_list(l.sh, &recs, &n))
	}
	if rc < 0 {
		valueError(errmsg)
	}
	var res []seuserRec
	if n > 0 {
		for _, u := range unsafe.Slice(recs, int(n)) {
			res = append(res, seuserRec{goStr(C.semanage_seuser_get_name(u)), goStr(C.semanage_seuser_get_sename(u)), goStr(C.semanage_seuser_get_mlsrange(u))})
			C.semanage_seuser_free(u)
		}
	}
	C.free(unsafe.Pointer(recs))
	return res
}

// Deleteall deletes all local login mappings.
func (l *LoginRecords) Deleteall() {
	recs := l.list(true, T("Could not list login mappings"))
	l.begin()
	for _, u := range recs {
		l.delete(u.name)
	}
	l.commit()
}

type loginEntry struct{ sename, mlsrange, service string }

func (l *LoginRecords) getAllLogins() map[string]loginEntry {
	d := map[string]loginEntry{}
	l.loginsPath = selinux.PolicyRoot() + "/logins"
	entries, err := os.ReadDir(l.loginsPath)
	if err != nil {
		return d
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := os.Stat(filepath.Join(l.loginsPath, e.Name()))
		if err != nil || info.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(l.loginsPath, e.Name()))
		if err != nil {
			pyexc.RaiseOSError(err)
		}
		rec := strings.Split(strings.TrimRight(string(data), " \t\n\r\x0b\x0c"), ":")
		if len(rec) < 3 {
			continue
		}
		d[e.Name()] = loginEntry{rec[1], rec[2], rec[0]}
	}
	return d
}

func (l *LoginRecords) getAll(local bool) map[string]loginEntry {
	d := map[string]loginEntry{}
	for _, u := range l.list(local, T("Could not list login mappings")) {
		d[u.name] = loginEntry{u.sename, u.mlsrange, "*"}
	}
	return d
}

// Customized returns the local login mappings as add commands.
func (l *LoginRecords) Customized() []string {
	var res []string
	d := l.getAll(true)
	for _, k := range sortedKeys(d) {
		if d[k].mlsrange != "" {
			res = append(res, sprintf("-a -s %s -r '%s' %s", d[k].sename, d[k].mlsrange, k))
		} else {
			res = append(res, sprintf("-a -s %s %s", d[k].sename, k))
		}
	}
	return res
}

// List prints the login mappings.
func (l *LoginRecords) List(heading, locallist bool) {
	d := l.getAll(locallist)
	ld := l.getAllLogins()
	lkeys := sortedKeys(ld)
	keys := sortedKeys(d)
	if len(keys) == 0 && len(lkeys) == 0 {
		return
	}
	if isMLS == 1 {
		if heading {
			print(sprintf("\n%-20s %-20s %-20s %s\n", T("Login Name"), T("SELinux User"), T("MLS/MCS Range"), T("Service")))
		}
		for _, k := range keys {
			u := d[k]
			print(sprintf("%-20s %-20s %-20s %s", k, u.sename, translate(u.mlsrange, true), u.service))
		}
		if len(lkeys) > 0 {
			print("\nLocal customization in " + l.loginsPath)
		}
		for _, k := range lkeys {
			u := ld[k]
			print(sprintf("%-20s %-20s %-20s %s", k, u.sename, translate(u.mlsrange, true), u.service))
		}
	} else {
		if heading {
			print(sprintf("\n%-25s %-25s\n", T("Login Name"), T("SELinux User")))
		}
		for _, k := range keys {
			print(sprintf("%-25s %-25s", k, d[k].sename))
		}
	}
}

func getseuserbyname(name string) (string, string) {
	seuser, level, err := selinux.GetSeuserByName(name)
	oschk(err)
	return seuser, level
}
