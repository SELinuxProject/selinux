// SPDX-License-Identifier: GPL-2.0-or-later

// Package seobject is a Go port of python/semanage/seobject.py. Every
// object type keeps the structure of the Python class it replaces, so
// that the two implementations can be compared line by line: the same
// libsemanage calls in the same order, the same messages, the same
// output formats and the same audit records.
package seobject

/*
#cgo pkg-config: libsemanage
#include <stdlib.h>
#include <semanage/semanage.h>
#include <errno.h>

static int get_errno(void) { return errno; }
*/
import "C"

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"

	"github.com/SELinuxProject/selinux/go/internal/argparse"
	"github.com/SELinuxProject/selinux/go/internal/audit"
	"github.com/SELinuxProject/selinux/go/internal/gettext"
	"github.com/SELinuxProject/selinux/go/internal/policy"
	"github.com/SELinuxProject/selinux/go/internal/pyexc"
	"github.com/SELinuxProject/selinux/go/internal/pyfmt"
	"github.com/SELinuxProject/selinux/go/internal/pyio"
	"github.com/SELinuxProject/selinux/go/internal/selinux"
)

// T translates a message.
func T(s string) string { return gettext.T(s) }

// fmtNamed implements str.format() with keyword arguments.
func fmtNamed(s string, kv ...string) string {
	pairs := make([]string, 0, len(kv))
	for i := 0; i+1 < len(kv); i += 2 {
		pairs = append(pairs, "{"+kv[i]+"}", kv[i+1])
	}
	return strings.NewReplacer(pairs...).Replace(s)
}

func valueError(format string, args ...any) {
	pyexc.ValueError("%s", sprintf(format, args...))
}

func print(s string) { pyio.Print(pyfmt.Display(s)) }

func truthy(s string) bool { return pyfmt.StrTruthy(s) }

// chk mirrors the exception wrappers of the Python bindings: a
// libsemanage function returning a negative value raises OSError with
// the current errno before the caller sees the return value.
func chk(rc C.int) C.int {
	if rc < 0 {
		panic(pyexc.FromErrno(syscall.Errno(C.get_errno())))
	}
	return rc
}

// swigInt raises the OverflowError with which the SWIG wrappers of the
// Python bindings reject an integer argument outside the range of its
// C type, instead of letting the value be truncated by the conversion.
func swigInt(fn string, arg int, ctype string, v, min, max int64) {
	if v < min || v > max {
		pyexc.Raise("OverflowError", fmt.Sprintf("in method '%s', argument %d of type '%s'", fn, arg, ctype))
	}
}

// oschk raises the OSError for a failed libselinux call.
func oschk(err error) {
	if err != nil {
		if errno, ok := err.(syscall.Errno); ok {
			panic(pyexc.FromErrno(errno))
		}
		pyexc.RaiseOSError(err)
	}
}

// Class level state of semanageRecords, shared by all objects.
var (
	handle      *C.semanage_handle_t
	transaction bool
	isMLS       int
)

// arena keeps C strings until it is freed.
type arena []unsafe.Pointer

func (a *arena) s(v string) *C.char {
	if v == pyfmt.None {
		return nil
	}
	p := C.CString(v)
	*a = append(*a, unsafe.Pointer(p))
	return p
}

func (a *arena) free() {
	for _, p := range *a {
		C.free(p)
	}
	*a = nil
}

func goStr(p *C.char) string {
	if p == nil {
		return ""
	}
	return C.GoString(p)
}

// Program name used in audit records (sys.argv[0] of the Python tool,
// which is the path the kernel ran the script with).
var argv0 = func() string {
	if len(os.Args) == 0 {
		return ""
	}
	a := os.Args[0]
	if !strings.Contains(a, "/") {
		if p, err := exec.LookPath(a); err == nil {
			return p
		}
	}
	return a
}()

// ---------------------------------------------------------------------
// Audit logging

type logger interface {
	log(msg, name, sename, serole, serange, oldsename, oldserole, oldserange string)
	logRemove(msg, name, sename, serole, serange, oldsename, oldserole, oldserange string)
	logChange(msg string)
	commit(success int)
}

var auditFD = -2

// auditAvailable is the result of the probe that seobject.py runs when
// it is imported: audit.audit_close(audit.audit_open()). When it fails
// (the bindings raise OSError), the syslog logger is used instead.
var auditAvailable = func() bool {
	fd := audit.Open()
	if fd < 0 {
		return false
	}
	audit.Close(fd)
	return true
}()

type auditEntry struct {
	typ                                            int
	msg, name                                      string
	sename, serole, serange, osename, oserole, osr string
}

type auditLogger struct {
	list       []auditEntry
	changeList []string
}

func newLogger() logger {
	if !auditAvailable {
		return &syslogLogger{}
	}
	if auditFD == -2 {
		auditFD = audit.Open()
	}
	return &auditLogger{}
}

// syslogLogger is the logger class of seobject.py for systems without
// the audit bindings.
type syslogLogger struct {
	list []string
}

func (l *syslogLogger) log(msg, name, sename, serole, serange, oldsename, oldserole, oldserange string) {
	message := " " + msg + " name=" + name
	if sename != "" {
		message += " sename=" + sename
	}
	if oldsename != "" {
		message += " oldsename=" + oldsename
	}
	if serole != "" {
		message += " role=" + serole
	}
	if oldserole != "" {
		message += " old_role=" + oldserole
	}
	if truthy(serange) {
		message += " MLSRange=" + serange
	}
	if truthy(oldserange) {
		message += " old_MLSRange=" + oldserange
	}
	l.list = append(l.list, pyfmt.Display(message))
}

func (l *syslogLogger) logRemove(msg, name, sename, serole, serange, oldsename, oldserole, oldserange string) {
	l.log(msg, name, sename, serole, serange, oldsename, oldserole, oldserange)
}

func (l *syslogLogger) logChange(msg string) {
	l.list = append(l.list, " "+pyfmt.Display(msg))
}

func (l *syslogLogger) commit(success int) {
	message := "Failed: "
	if success == 1 {
		message = "Successful: "
	}
	ident := argv0
	if i := strings.LastIndex(ident, "/"); i >= 0 {
		ident = ident[i+1:]
	}
	// as in seobject.py, the list is not emptied
	for _, m := range l.list {
		audit.Syslog(ident, message+m)
	}
}

func (l *auditLogger) log(msg, name, sename, serole, serange, oldsename, oldserole, oldserange string) {
	sep := "-"
	if sename != oldsename {
		msg += sep + "sename"
		sep = ","
	}
	if serole != oldserole {
		msg += sep + "role"
		sep = ","
	}
	if serange != oldserange {
		msg += sep + "range"
	}
	l.list = append(l.list, auditEntry{audit.RoleAssign, msg, name, sename, serole, serange, oldsename, oldserole, oldserange})
}

func (l *auditLogger) logRemove(msg, name, sename, serole, serange, oldsename, oldserole, oldserange string) {
	l.list = append(l.list, auditEntry{audit.RoleRemove, msg, name, sename, serole, serange, oldsename, oldserole, oldserange})
}

func (l *auditLogger) logChange(msg string) {
	l.changeList = append(l.changeList, pyfmt.Display(msg))
}

func (l *auditLogger) commit(success int) {
	for _, e := range l.list {
		audit.SemanageMessage(auditFD, e.typ, argv0, e.msg, e.name, 0, e.sename, e.serole, e.serange, e.osename, e.oserole, e.osr, "", "", "", success)
	}
	for _, m := range l.changeList {
		audit.UserCommMessage(auditFD, audit.UserMacConfigChange, m, "semanage", "", "", "", success)
	}
	l.list = nil
	l.changeList = nil
}

type nullLogger struct{}

func (nullLogger) log(msg, name, sename, serole, serange, oldsename, oldserole, oldserange string) {
}
func (nullLogger) logRemove(msg, name, sename, serole, serange, oldsename, oldserole, oldserange string) {
}
func (nullLogger) logChange(msg string) {}
func (nullLogger) commit(success int)   {}

func encodeNV(name, value string) string { return audit.EncodeNVString(name, value) }

// ---------------------------------------------------------------------
// MLS translation

func translate(raw string, prepend bool) string {
	filler := "a:b:c:"
	context := raw
	if prepend {
		context = filler + raw
	}
	trans, rc, err := selinux.RawToTrans(context)
	oschk(err)
	if rc != 0 {
		return raw
	}
	if prepend {
		if len(trans) >= len(filler) {
			trans = trans[len(filler):]
		} else {
			trans = ""
		}
	}
	if trans == "" {
		return raw
	}
	return trans
}

func untranslate(trans string, prepend bool) string {
	filler := "a:b:c:"
	context := trans
	if prepend {
		context = filler + trans
	}
	raw, rc, err := selinux.TransToRaw(context)
	oschk(err)
	if rc != 0 {
		return trans
	}
	if prepend {
		if len(raw) >= len(filler) {
			raw = raw[len(filler):]
		} else {
			raw = ""
		}
	}
	if raw == "" {
		return trans
	}
	return raw
}

// ---------------------------------------------------------------------
// The loaded policy (sepolicy's module level _pol)

var pol *policy.Policy

func loadPolicy(path string) {
	p, err := policy.Load(path)
	if err != nil {
		valueError(T("Failed to read %s policy file"), path)
	}
	if pol != nil {
		pol.Close()
	}
	pol = p
}

func loadStorePolicy(store string) {
	if path, ok := policy.StorePolicyPath(store); ok {
		loadPolicy(path)
	}
}

func getPolicy() *policy.Policy {
	if pol == nil {
		path, ok := policy.InstalledPolicyPath()
		if !ok {
			valueError(T("No SELinux Policy installed"))
		}
		loadPolicy(path)
	}
	return pol
}

// attributeTypes is list(sepolicy.info(sepolicy.ATTRIBUTE, name))[0]["types"].
func attributeTypes(name string) []string {
	types, ok := getPolicy().AttributeTypes(name)
	if !ok {
		pyexc.Raise("IndexError", "list index out of range")
	}
	return types
}

func realTypeName(name string) string {
	if !truthy(name) {
		return name
	}
	return getPolicy().RealTypeName(name)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------
// semanageRecords

// Records is the semanageRecords base class.
type Records struct {
	store    string
	args     *argparse.Namespace
	noreload bool
	sh       *C.semanage_handle_t
	mylog    logger
	// commitHook lets fcontextRecords override commit().
	commitHook func()
}

func nsStore(ns *argparse.Namespace) string {
	if ns == nil || !ns.Has("store") {
		return ""
	}
	return ns.Str("store")
}

func (r *Records) init(args *argparse.Namespace) {
	r.args = args
	if args != nil {
		r.noreload = args.Bool("noreload")
	}
	r.store = nsStore(args)
	r.sh = getHandle(r.store)

	localstore, err := selinux.GetPolicyType()
	oschk(err)
	if r.store == "" || r.store == localstore {
		r.mylog = newLogger()
	} else {
		loadStorePolicy(r.store)
		oschk(selinux.SetPolicyRoot(selinux.Path() + r.store))
		r.mylog = nullLogger{}
	}
}

// NewRecords creates a plain semanageRecords object (used by import).
func NewRecords(args *argparse.Namespace) *Records {
	r := &Records{}
	r.init(args)
	return r
}

func getHandle(store string) *C.semanage_handle_t {
	if handle != nil {
		return handle
	}
	h := C.semanage_handle_create()
	if h == nil {
		valueError(T("Could not create semanage handle"))
	}
	if !transaction && store != "" {
		var a arena
		C.semanage_select_store(h, a.s(store), C.SEMANAGE_CON_DIRECT)
		a.free()
	}
	if chk(C.semanage_is_managed(h)) == 0 {
		C.semanage_handle_destroy(h)
		valueError(T("SELinux policy is not managed or store cannot be accessed."))
	}
	if chk(C.semanage_access_check(h)) < C.SEMANAGE_CAN_READ {
		C.semanage_handle_destroy(h)
		valueError(T("Cannot read policy store."))
	}
	if chk(C.semanage_connect(h)) < 0 {
		C.semanage_handle_destroy(h)
		valueError(T("Could not establish semanage connection"))
	}
	isMLS = int(chk(C.semanage_mls_enabled(h)))
	if isMLS < 0 {
		C.semanage_handle_destroy(h)
		valueError(T("Could not test MLS enabled status"))
	}
	handle = h
	return handle
}

// Start begins an import transaction.
func (r *Records) Start() {
	if transaction {
		valueError(T("Semanage transaction already in progress"))
	}
	r.begin()
	transaction = true
}

func (r *Records) begin() {
	if transaction {
		return
	}
	if chk(C.semanage_begin_transaction(r.sh)) < 0 {
		valueError(T("Could not start semanage transaction"))
	}
}

func (r *Records) commit() {
	if r.commitHook != nil {
		r.commitHook()
		return
	}
	r.baseCommit()
}

func (r *Records) baseCommit() {
	if transaction {
		return
	}
	if r.noreload {
		C.semanage_set_reload(r.sh, 0)
	}
	if chk(C.semanage_commit(r.sh)) < 0 {
		r.mylog.commit(0)
		valueError(T("Could not commit semanage transaction"))
	}
	r.mylog.commit(1)
}

// Finish commits an import transaction.
func (r *Records) Finish() {
	if !transaction {
		valueError(T("Semanage transaction not in progress"))
	}
	transaction = false
	r.commit()
}

// Object is the interface the command line uses for all object types.
type Object interface {
	Customized() []string
	Deleteall()
}

// pyIndex indexes a two-element sequence the way Python does, which
// also accepts -1 and -2.
func pyIndex(seq [2]string, i int) string {
	if i < 0 {
		i += 2
	}
	if i < 0 || i > 1 {
		pyexc.Raise("IndexError", "tuple index out of range")
	}
	return seq[i]
}

func sprintf(format string, args ...any) string {
	if len(args) == 0 {
		return pyfmt.Display(format)
	}
	return pyfmt.Display(fmt.Sprintf(format, args...))
}

// AllRoles is sepolicy.get_all_roles() as used by the CheckRole action:
// all roles but object_r, or none if no policy can be loaded.
func AllRoles() (roles []string) {
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(*pyexc.Exception); ok && e.Class == "ValueError" {
				roles = nil
				return
			}
			panic(r)
		}
	}()
	for _, r := range getPolicy().Roles() {
		if r != "object_r" {
			roles = append(roles, r)
		}
	}
	return roles
}
