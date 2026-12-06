// SPDX-License-Identifier: GPL-2.0-or-later

package seobject

/*
#include <stdlib.h>
#include <netdb.h>
#include <semanage/semanage.h>

static int proto_number(const char *name)
{
	struct protoent *p = getprotobyname(name);
	return p ? p->p_proto : -1;
}
*/
import "C"

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"unsafe"

	"github.com/SELinuxProject/selinux/go/internal/argparse"
	"github.com/SELinuxProject/selinux/go/internal/policy"
	"github.com/SELinuxProject/selinux/go/internal/pyexc"
	"github.com/SELinuxProject/selinux/go/internal/pyfmt"
)

// pyInt is int(s, base) raising ValueError like Python.
func pyInt(s string, base int) int64 {
	n, err := pyfmt.Int(s, base)
	if err != nil {
		pyexc.Raise("ValueError", err.Error())
	}
	return n
}

// protoNumber is socket.getprotobyname().
func protoNumber(name string) (int, bool) {
	var a arena
	defer a.free()
	if n := C.proto_number(a.s(name)); n >= 0 {
		return int(n), true
	}
	return 0, false
}

func getprotobyname(name string) string {
	n, ok := protoNumber(name)
	if !ok {
		pyexc.Raise("OSError", "protocol not found")
	}
	return strconv.Itoa(n)
}

type context struct {
	user, role, typ, mls string
}

func readContext(con *C.semanage_context_t) context {
	return context{goStr(C.semanage_context_get_user(con)), goStr(C.semanage_context_get_role(con)),
		goStr(C.semanage_context_get_type(con)), goStr(C.semanage_context_get_mls(con))}
}

// newObjectContext creates system_u:object_r:<type>[:<range>]; errors
// use the (already formatted) messages of the given object type.
func newObjectContext(sh *C.semanage_handle_t, typ, serange string, msgs [5]string) *C.semanage_context_t {
	var a arena
	defer a.free()
	var con *C.semanage_context_t
	if chk(C.semanage_context_create(sh, &con)) < 0 {
		valueError(msgs[0])
	}
	if chk(C.semanage_context_set_user(sh, con, a.s("system_u"))) < 0 {
		valueError(msgs[1])
	}
	if chk(C.semanage_context_set_role(sh, con, a.s("object_r"))) < 0 {
		valueError(msgs[2])
	}
	if chk(C.semanage_context_set_type(sh, con, a.s(typ))) < 0 {
		valueError(msgs[3])
	}
	if isMLS == 1 && serange != "" {
		if chk(C.semanage_context_set_mls(sh, con, a.s(serange))) < 0 {
			valueError(msgs[4])
		}
	}
	return con
}

// ---------------------------------------------------------------------
// portRecords

// PortRecords is portRecords.
type PortRecords struct {
	Records
	validTypes []string
}

// NewPortRecords creates a portRecords object.
func NewPortRecords(args *argparse.Namespace) *PortRecords {
	p := &PortRecords{}
	p.init(args)
	p.validTypes = attributeTypes("port_type")
	return p
}

var protocols = map[string]C.int{
	"tcp":  C.SEMANAGE_PROTO_TCP,
	"udp":  C.SEMANAGE_PROTO_UDP,
	"sctp": C.SEMANAGE_PROTO_SCTP,
	"dccp": C.SEMANAGE_PROTO_DCCP,
}

func (p *PortRecords) genkey(port, proto string) (*C.semanage_port_key_t, C.int, int, int) {
	protoD, ok := protocols[proto]
	if !ok {
		valueError(T("Protocol has to be one of udp, tcp, dccp or sctp"))
	}
	if port == "" {
		valueError(T("Port is required"))
	}
	ports := strings.SplitN(port, "-", 2)
	var low, high int64
	if len(ports) == 1 {
		low = pyInt(ports[0], 10)
		high = low
	} else {
		low = pyInt(ports[0], 10)
		high = pyInt(ports[1], 10)
	}
	if low < 1 || low > high || high > 65535 {
		valueError(T("Invalid Port"))
	}
	var k *C.semanage_port_key_t
	if chk(C.semanage_port_key_create(p.sh, C.int(low), C.int(high), protoD, &k)) < 0 {
		valueError(fmtNamed(T("Could not create a key for {proto}/{port}"), "proto", proto, "port", port))
	}
	return k, protoD, int(low), int(high)
}

func (p *PortRecords) add(port, proto, serange, typ string) {
	if isMLS == 1 {
		if serange == "" {
			serange = "s0"
		} else {
			serange = untranslate(serange, true)
		}
	}
	if typ == "" {
		valueError(T("Type is required"))
	}
	typ = realTypeName(typ)
	if !contains(p.validTypes, typ) {
		valueError(T("Type %s is invalid, must be a port type"), typ)
	}
	k, protoD, low, high := p.genkey(port, proto)
	var rec *C.semanage_port_t
	if chk(C.semanage_port_create(p.sh, &rec)) < 0 {
		valueError(fmtNamed(T("Could not create port for {proto}/{port}"), "proto", proto, "port", port))
	}
	C.semanage_port_set_proto(rec, protoD)
	C.semanage_port_set_range(rec, C.int(low), C.int(high))
	msgs := [5]string{
		fmtNamed(T("Could not create context for {proto}/{port}"), "proto", proto, "port", port),
		fmtNamed(T("Could not set user in port context for {proto}/{port}"), "proto", proto, "port", port),
		fmtNamed(T("Could not set role in port context for {proto}/{port}"), "proto", proto, "port", port),
		fmtNamed(T("Could not set type in port context for {proto}/{port}"), "proto", proto, "port", port),
		fmtNamed(T("Could not set mls fields in port context for {proto}/{port}"), "proto", proto, "port", port),
	}
	con := newObjectContext(p.sh, typ, serange, msgs)
	if chk(C.semanage_port_set_con(p.sh, rec, con)) < 0 {
		valueError(fmtNamed(T("Could not set port context for {proto}/{port}"), "proto", proto, "port", port))
	}
	if chk(C.semanage_port_modify_local(p.sh, k, rec)) < 0 {
		valueError(fmtNamed(T("Could not add port {proto}/{port}"), "proto", proto, "port", port))
	}
	C.semanage_context_free(con)
	C.semanage_port_key_free(k)
	C.semanage_port_free(rec)
	p.mylog.logChange(sprintf("resrc=port op=add lport=%s proto=%s tcontext=%s:%s:%s:%s", port, getprotobyname(proto), "system_u", "object_r", typ, serange))
}

// Add adds a port definition (or modifies an existing one).
func (p *PortRecords) Add(port, proto, serange, typ string) {
	p.begin()
	if p.exists(port, proto) {
		print(fmtNamed(T("Port {proto}/{port} already defined, modifying instead"), "proto", proto, "port", port))
		p.modify(port, proto, serange, typ)
	} else {
		p.add(port, proto, serange, typ)
	}
	p.commit()
}

func (p *PortRecords) exists(port, proto string) bool {
	k, _, _, _ := p.genkey(port, proto)
	var exists C.int
	if chk(C.semanage_port_exists(p.sh, k, &exists)) < 0 {
		valueError(fmtNamed(T("Could not check if port {proto}/{port} is defined"), "proto", proto, "port", port))
	}
	C.semanage_port_key_free(k)
	return exists != 0
}

func (p *PortRecords) modify(port, proto, serange, setype string) {
	if serange == "" && setype == "" {
		if isMLS == 1 {
			valueError(T("Requires setype or serange"))
		}
		valueError(T("Requires setype"))
	}
	setype = realTypeName(setype)
	if truthy(setype) && !contains(p.validTypes, setype) {
		valueError(T("Type %s is invalid, must be a port type"), setype)
	}
	k, _, _, _ := p.genkey(port, proto)
	var exists C.int
	if chk(C.semanage_port_exists(p.sh, k, &exists)) < 0 {
		valueError(fmtNamed(T("Could not check if port {proto}/{port} is defined"), "proto", proto, "port", port))
	}
	if exists == 0 {
		valueError(fmtNamed(T("Port {proto}/{port} is not defined"), "proto", proto, "port", port))
	}
	var rec *C.semanage_port_t
	if chk(C.semanage_port_query(p.sh, k, &rec)) < 0 {
		valueError(fmtNamed(T("Could not query port {proto}/{port}"), "proto", proto, "port", port))
	}
	con := C.semanage_port_get_con(rec)
	var a arena
	defer a.free()
	if isMLS == 1 {
		if serange == "" {
			serange = "s0"
		} else {
			chk(C.semanage_context_set_mls(p.sh, con, a.s(untranslate(serange, true))))
		}
	}
	if truthy(setype) {
		chk(C.semanage_context_set_type(p.sh, con, a.s(setype)))
	}
	if chk(C.semanage_port_modify_local(p.sh, k, rec)) < 0 {
		valueError(fmtNamed(T("Could not modify port {proto}/{port}"), "proto", proto, "port", port))
	}
	C.semanage_port_key_free(k)
	C.semanage_port_free(rec)
	p.mylog.logChange(sprintf("resrc=port op=modify lport=%s proto=%s tcontext=%s:%s:%s:%s", port, getprotobyname(proto), "system_u", "object_r", setype, serange))
}

// Modify modifies a port definition.
func (p *PortRecords) Modify(port, proto, serange, setype string) {
	p.begin()
	p.modify(port, proto, serange, setype)
	p.commit()
}

type portRec struct {
	low, high int
	proto     string
	con       context
}

func (p *PortRecords) list(local bool) ([]portRec, bool) {
	var recs **C.semanage_port_t
	var n C.uint
	var rc C.int
	if local {
		rc = chk(C.semanage_port_list_local(p.sh, &recs, &n))
	} else {
		rc = chk(C.semanage_port_list(p.sh, &recs, &n))
	}
	if rc < 0 {
		return nil, false
	}
	var res []portRec
	if n > 0 {
		for _, r := range unsafe.Slice(recs, int(n)) {
			res = append(res, portRec{int(chk(C.semanage_port_get_low(r))), int(chk(C.semanage_port_get_high(r))),
				goStr(C.semanage_port_get_proto_str(chk(C.semanage_port_get_proto(r)))), readContext(C.semanage_port_get_con(r))})
			C.semanage_port_free(r)
		}
	}
	C.free(unsafe.Pointer(recs))
	return res, true
}

// Deleteall deletes all local port definitions.
func (p *PortRecords) Deleteall() {
	plist, ok := p.list(true)
	if !ok {
		valueError(T("Could not list the ports"))
	}
	p.begin()
	for _, r := range plist {
		portStr := sprintf("%d-%d", r.low, r.high)
		k, _, low, high := p.genkey(portStr, r.proto)
		if chk(C.semanage_port_del_local(p.sh, k)) < 0 {
			valueError(T("Could not delete the port %s"), portStr)
		}
		C.semanage_port_key_free(k)
		if low == high {
			portStr = strconv.Itoa(low)
		}
		p.mylog.logChange(sprintf("resrc=port op=delete lport=%s proto=%s", portStr, getprotobyname(r.proto)))
	}
	p.commit()
}

func (p *PortRecords) delete(port, proto string) {
	k, _, _, _ := p.genkey(port, proto)
	var exists C.int
	if chk(C.semanage_port_exists(p.sh, k, &exists)) < 0 {
		valueError(fmtNamed(T("Could not check if port {proto}/{port} is defined"), "proto", proto, "port", port))
	}
	if exists == 0 {
		valueError(fmtNamed(T("Port {proto}/{port} is not defined"), "proto", proto, "port", port))
	}
	if chk(C.semanage_port_exists_local(p.sh, k, &exists)) < 0 {
		valueError(fmtNamed(T("Could not check if port {proto}/{port} is defined"), "proto", proto, "port", port))
	}
	if exists == 0 {
		valueError(fmtNamed(T("Port {proto}/{port} is defined in policy, cannot be deleted"), "proto", proto, "port", port))
	}
	if chk(C.semanage_port_del_local(p.sh, k)) < 0 {
		valueError(fmtNamed(T("Could not delete port {proto}/{port}"), "proto", proto, "port", port))
	}
	C.semanage_port_key_free(k)
	p.mylog.logChange(sprintf("resrc=port op=delete lport=%s proto=%s", port, getprotobyname(proto)))
}

// Delete deletes a port definition.
func (p *PortRecords) Delete(port, proto string) {
	p.begin()
	p.delete(port, proto)
	p.commit()
}

type portKey struct {
	low, high int
	proto     string
}

func (p *PortRecords) getAll(local bool) (map[portKey]context, []portKey) {
	plist, ok := p.list(local)
	if !ok {
		valueError(T("Could not list ports"))
	}
	d := map[portKey]context{}
	var keys []portKey
	for _, r := range plist {
		k := portKey{r.low, r.high, r.proto}
		if _, ok := d[k]; !ok {
			keys = append(keys, k)
		}
		d[k] = r.con
	}
	return d, keys
}

// Customized returns the local port definitions as add commands.
func (p *PortRecords) Customized() []string {
	var l []string
	d, keys := p.getAll(true)
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.low != b.low {
			return a.low < b.low
		}
		if a.high != b.high {
			return a.high < b.high
		}
		return a.proto < b.proto
	})
	for _, k := range keys {
		port := strconv.Itoa(k.low)
		if k.low != k.high {
			port = sprintf("%d-%d", k.low, k.high)
		}
		c := d[k]
		if c.mls != "" {
			l = append(l, sprintf("-a -t %s -r '%s' -p %s %s", c.typ, c.mls, k.proto, port))
		} else {
			l = append(l, sprintf("-a -t %s -p %s %s", c.typ, k.proto, port))
		}
	}
	return l
}

type typeProto struct{ typ, proto string }

func groupByType[R any](recs []R, key func(R) typeProto, value func(R) string) (map[typeProto][]string, []typeProto) {
	d := map[typeProto][]string{}
	var keys []typeProto
	for _, r := range recs {
		k := key(r)
		if _, ok := d[k]; !ok {
			keys = append(keys, k)
		}
		d[k] = append(d[k], value(r))
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].typ != keys[j].typ {
			return keys[i].typ < keys[j].typ
		}
		return keys[i].proto < keys[j].proto
	})
	return d, keys
}

// List prints the port definitions grouped by type.
func (p *PortRecords) List(heading, locallist bool) {
	plist, ok := p.list(locallist)
	if !ok {
		valueError(T("Could not list ports"))
	}
	d, keys := groupByType(plist, func(r portRec) typeProto { return typeProto{r.con.typ, r.proto} },
		func(r portRec) string {
			if r.low == r.high {
				return strconv.Itoa(r.low)
			}
			return sprintf("%d-%d", r.low, r.high)
		})
	if len(d) == 0 {
		return
	}
	if heading {
		print(sprintf("%-30s %-8s %s\n", T("SELinux Port Type"), T("Proto"), T("Port Number")))
	}
	for _, k := range keys {
		print(sprintf("%-30s %-8s ", k.typ, k.proto) + strings.Join(d[k], ", "))
	}
}

// ---------------------------------------------------------------------
// ibpkeyRecords

// storeTypesWithAttr implements the setools TypeQuery that the ibpkey
// and ibendport classes run against the policy of the selected store;
// any failure yields no valid types.
func storeTypesWithAttr(store, attr string) []string {
	var path string
	var ok bool
	if store == "" {
		path, ok = policy.InstalledPolicyPath()
	} else {
		path, ok = policy.StorePolicyPath(store)
	}
	if !ok {
		return nil
	}
	pl, err := policy.Load(path)
	if err != nil {
		return nil
	}
	defer pl.Close()
	types, _ := pl.AttributeTypes(attr)
	return types
}

// IbpkeyRecords is ibpkeyRecords.
type IbpkeyRecords struct {
	Records
	validTypes []string
}

// NewIbpkeyRecords creates an ibpkeyRecords object.
func NewIbpkeyRecords(args *argparse.Namespace) *IbpkeyRecords {
	p := &IbpkeyRecords{}
	p.init(args)
	p.validTypes = storeTypesWithAttr(p.store, "ibpkey_type")
	return p
}

func (p *IbpkeyRecords) genkey(pkey, subnetPrefix string) (*C.semanage_ibpkey_key_t, int, int) {
	if subnetPrefix == "" {
		valueError(T("Subnet Prefix is required"))
	}
	pkeys := strings.Split(pkey, "-")
	var low, high int64
	if len(pkeys) == 1 {
		low = pyInt(pkeys[0], 0)
		high = low
	} else {
		low = pyInt(pkeys[0], 0)
		high = pyInt(pkeys[1], 0)
	}
	if high > 65535 {
		valueError(T("Invalid Pkey"))
	}
	var a arena
	defer a.free()
	var k *C.semanage_ibpkey_key_t
	swigInt("semanage_ibpkey_key_create", 3, "int", low, math.MinInt32, math.MaxInt32)
	swigInt("semanage_ibpkey_key_create", 4, "int", high, math.MinInt32, math.MaxInt32)
	if chk(C.semanage_ibpkey_key_create(p.sh, a.s(subnetPrefix), C.int(low), C.int(high), &k)) < 0 {
		valueError(fmtNamed(T("Could not create a key for {subnet_prefix}/{pkey}"), "subnet_prefix", subnetPrefix, "pkey", pkey))
	}
	return k, int(low), int(high)
}

func (p *IbpkeyRecords) f(msg, subnetPrefix, pkey string) string {
	return fmtNamed(T(msg), "subnet_prefix", subnetPrefix, "pkey", pkey)
}

func (p *IbpkeyRecords) add(pkey, subnetPrefix, serange, typ string) {
	if isMLS == 1 {
		if serange == "" {
			serange = "s0"
		} else {
			serange = untranslate(serange, true)
		}
	}
	if typ == "" {
		valueError(T("Type is required"))
	}
	typ = realTypeName(typ)
	if !contains(p.validTypes, typ) {
		valueError(T("Type %s is invalid, must be a ibpkey type"), typ)
	}
	k, low, high := p.genkey(pkey, subnetPrefix)
	var rec *C.semanage_ibpkey_t
	if chk(C.semanage_ibpkey_create(p.sh, &rec)) < 0 {
		valueError(p.f("Could not create ibpkey for {subnet_prefix}/{pkey}", subnetPrefix, pkey))
	}
	var a arena
	defer a.free()
	chk(C.semanage_ibpkey_set_subnet_prefix(p.sh, rec, a.s(subnetPrefix)))
	C.semanage_ibpkey_set_range(rec, C.int(low), C.int(high))
	msgs := [5]string{
		p.f("Could not create context for {subnet_prefix}/{pkey}", subnetPrefix, pkey),
		p.f("Could not set user in ibpkey context for {subnet_prefix}/{pkey}", subnetPrefix, pkey),
		p.f("Could not set role in ibpkey context for {subnet_prefix}/{pkey}", subnetPrefix, pkey),
		p.f("Could not set type in ibpkey context for {subnet_prefix}/{pkey}", subnetPrefix, pkey),
		p.f("Could not set mls fields in ibpkey context for {subnet_prefix}/{pkey}", subnetPrefix, pkey),
	}
	con := newObjectContext(p.sh, typ, serange, msgs)
	if chk(C.semanage_ibpkey_set_con(p.sh, rec, con)) < 0 {
		valueError(p.f("Could not set ibpkey context for {subnet_prefix}/{pkey}", subnetPrefix, pkey))
	}
	if chk(C.semanage_ibpkey_modify_local(p.sh, k, rec)) < 0 {
		valueError(p.f("Could not add ibpkey {subnet_prefix}/{pkey}", subnetPrefix, pkey))
	}
	C.semanage_context_free(con)
	C.semanage_ibpkey_key_free(k)
	C.semanage_ibpkey_free(rec)
}

// Add adds an ibpkey definition (or modifies an existing one).
func (p *IbpkeyRecords) Add(pkey, subnetPrefix, serange, typ string) {
	p.begin()
	if p.exists(pkey, subnetPrefix) {
		print(p.f("ibpkey {subnet_prefix}/{pkey} already defined, modifying instead", subnetPrefix, pkey))
		p.modify(pkey, subnetPrefix, serange, typ)
	} else {
		p.add(pkey, subnetPrefix, serange, typ)
	}
	p.commit()
}

func (p *IbpkeyRecords) exists(pkey, subnetPrefix string) bool {
	k, _, _ := p.genkey(pkey, subnetPrefix)
	var exists C.int
	if chk(C.semanage_ibpkey_exists(p.sh, k, &exists)) < 0 {
		// The Python code calls the misspelt method .formnat() here.
		pyexc.Raise("AttributeError", "'str' object has no attribute 'formnat'")
	}
	C.semanage_ibpkey_key_free(k)
	return exists != 0
}

func (p *IbpkeyRecords) modify(pkey, subnetPrefix, serange, setype string) {
	if serange == "" && setype == "" {
		if isMLS == 1 {
			valueError(T("Requires setype or serange"))
		}
		valueError(T("Requires setype"))
	}
	setype = realTypeName(setype)
	if truthy(setype) && !contains(p.validTypes, setype) {
		valueError(T("Type %s is invalid, must be a ibpkey type"), setype)
	}
	k, _, _ := p.genkey(pkey, subnetPrefix)
	var exists C.int
	if chk(C.semanage_ibpkey_exists(p.sh, k, &exists)) < 0 {
		valueError(p.f("Could not check if ibpkey {subnet_prefix}/{pkey} is defined", subnetPrefix, pkey))
	}
	if exists == 0 {
		valueError(p.f("ibpkey {subnet_prefix}/{pkey} is not defined", subnetPrefix, pkey))
	}
	var rec *C.semanage_ibpkey_t
	if chk(C.semanage_ibpkey_query(p.sh, k, &rec)) < 0 {
		valueError(p.f("Could not query ibpkey {subnet_prefix}/{pkey}", subnetPrefix, pkey))
	}
	con := C.semanage_ibpkey_get_con(rec)
	var a arena
	defer a.free()
	if isMLS == 1 && serange != "" {
		chk(C.semanage_context_set_mls(p.sh, con, a.s(untranslate(serange, true))))
	}
	if truthy(setype) {
		chk(C.semanage_context_set_type(p.sh, con, a.s(setype)))
	}
	if chk(C.semanage_ibpkey_modify_local(p.sh, k, rec)) < 0 {
		valueError(p.f("Could not modify ibpkey {subnet_prefix}/{pkey}", subnetPrefix, pkey))
	}
	C.semanage_ibpkey_key_free(k)
	C.semanage_ibpkey_free(rec)
}

// Modify modifies an ibpkey definition.
func (p *IbpkeyRecords) Modify(pkey, subnetPrefix, serange, setype string) {
	p.begin()
	p.modify(pkey, subnetPrefix, serange, setype)
	p.commit()
}

type ibpkeyRec struct {
	low, high    int
	subnetPrefix string
	con          context
}

func (p *IbpkeyRecords) list(local bool) ([]ibpkeyRec, bool) {
	var recs **C.semanage_ibpkey_t
	var n C.uint
	var rc C.int
	if local {
		rc = chk(C.semanage_ibpkey_list_local(p.sh, &recs, &n))
	} else {
		rc = chk(C.semanage_ibpkey_list(p.sh, &recs, &n))
	}
	if rc < 0 {
		return nil, false
	}
	var res []ibpkeyRec
	if n > 0 {
		for _, r := range unsafe.Slice(recs, int(n)) {
			var sp *C.char
			chk(C.semanage_ibpkey_get_subnet_prefix(p.sh, r, &sp))
			res = append(res, ibpkeyRec{int(chk(C.semanage_ibpkey_get_low(r))), int(chk(C.semanage_ibpkey_get_high(r))),
				goStr(sp), readContext(C.semanage_ibpkey_get_con(r))})
			C.free(unsafe.Pointer(sp))
			C.semanage_ibpkey_free(r)
		}
	}
	C.free(unsafe.Pointer(recs))
	return res, true
}

// Deleteall deletes all local ibpkey definitions.
func (p *IbpkeyRecords) Deleteall() {
	plist, ok := p.list(true)
	if !ok {
		valueError(T("Could not list the ibpkeys"))
	}
	p.begin()
	for _, r := range plist {
		pkeyStr := sprintf("%d-%d", r.low, r.high)
		k, _, _ := p.genkey(pkeyStr, r.subnetPrefix)
		if chk(C.semanage_ibpkey_del_local(p.sh, k)) < 0 {
			valueError(T("Could not delete the ibpkey %s"), pkeyStr)
		}
		C.semanage_ibpkey_key_free(k)
	}
	p.commit()
}

func (p *IbpkeyRecords) delete(pkey, subnetPrefix string) {
	k, _, _ := p.genkey(pkey, subnetPrefix)
	var exists C.int
	if chk(C.semanage_ibpkey_exists(p.sh, k, &exists)) < 0 {
		valueError(p.f("Could not check if ibpkey {subnet_prefix}/{pkey} is defined", subnetPrefix, pkey))
	}
	if exists == 0 {
		valueError(p.f("ibpkey {subnet_prefix}/{pkey} is not defined", subnetPrefix, pkey))
	}
	if chk(C.semanage_ibpkey_exists_local(p.sh, k, &exists)) < 0 {
		valueError(p.f("Could not check if ibpkey {subnet_prefix}/{pkey} is defined", subnetPrefix, pkey))
	}
	if exists == 0 {
		valueError(p.f("ibpkey {subnet_prefix}/{pkey} is defined in policy, cannot be deleted", subnetPrefix, pkey))
	}
	if chk(C.semanage_ibpkey_del_local(p.sh, k)) < 0 {
		valueError(p.f("Could not delete ibpkey {subnet_prefix}/{pkey}", subnetPrefix, pkey))
	}
	C.semanage_ibpkey_key_free(k)
}

// Delete deletes an ibpkey definition.
func (p *IbpkeyRecords) Delete(pkey, subnetPrefix string) {
	p.begin()
	p.delete(pkey, subnetPrefix)
	p.commit()
}

// Customized returns the local ibpkey definitions as add commands.
func (p *IbpkeyRecords) Customized() []string {
	plist, ok := p.list(true)
	if !ok {
		valueError(T("Could not list ibpkeys"))
	}
	type key struct {
		low, high int
		sp        string
	}
	d := map[key]context{}
	var keys []key
	for _, r := range plist {
		if r.con.typ == "reserved_ibpkey_t" {
			continue
		}
		k := key{r.low, r.high, r.subnetPrefix}
		if _, ok := d[k]; !ok {
			keys = append(keys, k)
		}
		d[k] = r.con
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.low != b.low {
			return a.low < b.low
		}
		if a.high != b.high {
			return a.high < b.high
		}
		return a.sp < b.sp
	})
	var l []string
	for _, k := range keys {
		port := strconv.Itoa(k.low)
		if k.low != k.high {
			port = sprintf("%d-%d", k.low, k.high)
		}
		c := d[k]
		if c.mls != "" {
			l = append(l, sprintf("-a -t %s -r '%s' -x %s %s", c.typ, c.mls, k.sp, port))
		} else {
			l = append(l, sprintf("-a -t %s -x %s %s", c.typ, k.sp, port))
		}
	}
	return l
}

// List prints the ibpkey definitions grouped by type.
func (p *IbpkeyRecords) List(heading, locallist bool) {
	plist, ok := p.list(locallist)
	if !ok {
		valueError(T("Could not list ibpkeys"))
	}
	d, keys := groupByType(plist, func(r ibpkeyRec) typeProto { return typeProto{r.con.typ, r.subnetPrefix} },
		func(r ibpkeyRec) string {
			if r.low == r.high {
				return sprintf("0x%x", r.low)
			}
			return sprintf("0x%x-0x%x", r.low, r.high)
		})
	if len(d) == 0 {
		return
	}
	if heading {
		print(sprintf("%-30s %-18s %s\n", T("SELinux IB Pkey Type"), T("Subnet_Prefix"), T("Pkey Number")))
	}
	for _, k := range keys {
		print(sprintf("%-30s %-18s ", k.typ, k.proto) + strings.Join(d[k], ", "))
	}
}

// ---------------------------------------------------------------------
// ibendportRecords

// IbendportRecords is ibendportRecords.
type IbendportRecords struct {
	Records
	validTypes []string
}

// NewIbendportRecords creates an ibendportRecords object.
func NewIbendportRecords(args *argparse.Namespace) *IbendportRecords {
	p := &IbendportRecords{}
	p.init(args)
	p.validTypes = storeTypesWithAttr(p.store, "ibendport_type")
	return p
}

func (p *IbendportRecords) genkey(ibendport, ibdevName string) (*C.semanage_ibendport_key_t, int) {
	if ibdevName == "" {
		valueError(T("IB device name is required"))
	}
	port := pyInt(ibendport, 10)
	if port > 255 || port < 1 {
		valueError(T("Invalid Port Number"))
	}
	var a arena
	defer a.free()
	var k *C.semanage_ibendport_key_t
	if chk(C.semanage_ibendport_key_create(p.sh, a.s(ibdevName), C.int(port), &k)) < 0 {
		valueError(fmtNamed(T("Could not create a key for ibendport {ibdev_name}/{ibendport}"), "ibdev_name", ibdevName, "ibendport", ibendport))
	}
	return k, int(port)
}

func (p *IbendportRecords) f(msg, ibdevName string, port any) string {
	ps := sprintf("%v", port)
	return fmtNamed(T(msg), "ibdev_name", ibdevName, "port", ps, "ibendport", ps)
}

func (p *IbendportRecords) add(ibendport, ibdevName, serange, typ string) {
	if isMLS == 1 {
		if serange == "" {
			serange = "s0"
		} else {
			serange = untranslate(serange, true)
		}
	}
	if typ == "" {
		valueError(T("Type is required"))
	}
	typ = realTypeName(typ)
	if !contains(p.validTypes, typ) {
		valueError(T("Type %s is invalid, must be an ibendport type"), typ)
	}
	k, port := p.genkey(ibendport, ibdevName)
	var rec *C.semanage_ibendport_t
	if chk(C.semanage_ibendport_create(p.sh, &rec)) < 0 {
		valueError(p.f("Could not create ibendport for {ibdev_name}/{port}", ibdevName, port))
	}
	var a arena
	defer a.free()
	chk(C.semanage_ibendport_set_ibdev_name(p.sh, rec, a.s(ibdevName)))
	C.semanage_ibendport_set_port(rec, C.int(port))
	msgs := [5]string{
		// the Python code formats this message with a missing key
		"",
		p.f("Could not set user in ibendport context for {ibdev_name}/{port}", ibdevName, port),
		p.f("Could not set role in ibendport context for {ibdev_name}/{port}", ibdevName, port),
		p.f("Could not set type in ibendport context for {ibdev_name}/{port}", ibdevName, port),
		p.f("Could not set mls fields in ibendport context for {ibdev_name}/{port}", ibdevName, port),
	}
	con := newObjectContext(p.sh, typ, serange, msgs)
	if chk(C.semanage_ibendport_set_con(p.sh, rec, con)) < 0 {
		valueError(p.f("Could not set ibendport context for {ibdev_name}/{port}", ibdevName, port))
	}
	if chk(C.semanage_ibendport_modify_local(p.sh, k, rec)) < 0 {
		valueError(p.f("Could not add ibendport {ibdev_name}/{port}", ibdevName, port))
	}
	C.semanage_context_free(con)
	C.semanage_ibendport_key_free(k)
	C.semanage_ibendport_free(rec)
}

// Add adds an ibendport definition (or modifies an existing one).
func (p *IbendportRecords) Add(ibendport, ibdevName, serange, typ string) {
	p.begin()
	if p.exists(ibendport, ibdevName) {
		print(p.f("ibendport {ibdev_name}/{port} already defined, modifying instead", ibdevName, ibendport))
		p.modify(ibendport, ibdevName, serange, typ)
	} else {
		p.add(ibendport, ibdevName, serange, typ)
	}
	p.commit()
}

func (p *IbendportRecords) exists(ibendport, ibdevName string) bool {
	k, port := p.genkey(ibendport, ibdevName)
	var exists C.int
	if chk(C.semanage_ibendport_exists(p.sh, k, &exists)) < 0 {
		valueError(p.f("Could not check if ibendport {ibdev_name}/{port} is defined", ibdevName, port))
	}
	C.semanage_ibendport_key_free(k)
	return exists != 0
}

func (p *IbendportRecords) modify(ibendport, ibdevName, serange, setype string) {
	if serange == "" && setype == "" {
		if isMLS == 1 {
			valueError(T("Requires setype or serange"))
		}
		valueError(T("Requires setype"))
	}
	setype = realTypeName(setype)
	if truthy(setype) && !contains(p.validTypes, setype) {
		valueError(T("Type %s is invalid, must be an ibendport type"), setype)
	}
	k, _ := p.genkey(ibendport, ibdevName)
	var exists C.int
	if chk(C.semanage_ibendport_exists(p.sh, k, &exists)) < 0 {
		valueError(p.f("Could not check if ibendport {ibdev_name}/{ibendport} is defined", ibdevName, ibendport))
	}
	if exists == 0 {
		valueError(p.f("ibendport {ibdev_name}/{ibendport} is not defined", ibdevName, ibendport))
	}
	var rec *C.semanage_ibendport_t
	if chk(C.semanage_ibendport_query(p.sh, k, &rec)) < 0 {
		valueError(p.f("Could not query ibendport {ibdev_name}/{ibendport}", ibdevName, ibendport))
	}
	con := C.semanage_ibendport_get_con(rec)
	var a arena
	defer a.free()
	if isMLS == 1 && serange != "" {
		chk(C.semanage_context_set_mls(p.sh, con, a.s(untranslate(serange, true))))
	}
	if truthy(setype) {
		chk(C.semanage_context_set_type(p.sh, con, a.s(setype)))
	}
	if chk(C.semanage_ibendport_modify_local(p.sh, k, rec)) < 0 {
		valueError(p.f("Could not modify ibendport {ibdev_name}/{ibendport}", ibdevName, ibendport))
	}
	C.semanage_ibendport_key_free(k)
	C.semanage_ibendport_free(rec)
}

// Modify modifies an ibendport definition.
func (p *IbendportRecords) Modify(ibendport, ibdevName, serange, setype string) {
	p.begin()
	p.modify(ibendport, ibdevName, serange, setype)
	p.commit()
}

type ibendportRec struct {
	port      int
	ibdevName string
	con       context
}

func (p *IbendportRecords) list(local bool) ([]ibendportRec, bool) {
	var recs **C.semanage_ibendport_t
	var n C.uint
	var rc C.int
	if local {
		rc = chk(C.semanage_ibendport_list_local(p.sh, &recs, &n))
	} else {
		rc = chk(C.semanage_ibendport_list(p.sh, &recs, &n))
	}
	if rc < 0 {
		return nil, false
	}
	var res []ibendportRec
	if n > 0 {
		for _, r := range unsafe.Slice(recs, int(n)) {
			var name *C.char
			chk(C.semanage_ibendport_get_ibdev_name(p.sh, r, &name))
			res = append(res, ibendportRec{int(chk(C.semanage_ibendport_get_port(r))), goStr(name), readContext(C.semanage_ibendport_get_con(r))})
			C.free(unsafe.Pointer(name))
			C.semanage_ibendport_free(r)
		}
	}
	C.free(unsafe.Pointer(recs))
	return res, true
}

// Deleteall deletes all local ibendport definitions.
func (p *IbendportRecords) Deleteall() {
	plist, ok := p.list(true)
	if !ok {
		valueError(T("Could not list the ibendports"))
	}
	p.begin()
	for _, r := range plist {
		k, port := p.genkey(strconv.Itoa(r.port), r.ibdevName)
		if chk(C.semanage_ibendport_del_local(p.sh, k)) < 0 {
			valueError(p.f("Could not delete the ibendport {ibdev_name}/{port}", r.ibdevName, port))
		}
		C.semanage_ibendport_key_free(k)
	}
	p.commit()
}

func (p *IbendportRecords) delete(ibendport, ibdevName string) {
	k, _ := p.genkey(ibendport, ibdevName)
	var exists C.int
	if chk(C.semanage_ibendport_exists(p.sh, k, &exists)) < 0 {
		valueError(p.f("Could not check if ibendport {ibdev_name}/{ibendport} is defined", ibdevName, ibendport))
	}
	if exists == 0 {
		valueError(p.f("ibendport {ibdev_name}/{ibendport} is not defined", ibdevName, ibendport))
	}
	if chk(C.semanage_ibendport_exists_local(p.sh, k, &exists)) < 0 {
		valueError(p.f("Could not check if ibendport {ibdev_name}/{ibendport} is defined", ibdevName, ibendport))
	}
	if exists == 0 {
		valueError(p.f("ibendport {ibdev_name}/{ibendport} is defined in policy, cannot be deleted", ibdevName, ibendport))
	}
	if chk(C.semanage_ibendport_del_local(p.sh, k)) < 0 {
		valueError(p.f("Could not delete ibendport {ibdev_name}/{ibendport}", ibdevName, ibendport))
	}
	C.semanage_ibendport_key_free(k)
}

// Delete deletes an ibendport definition.
func (p *IbendportRecords) Delete(ibendport, ibdevName string) {
	p.begin()
	p.delete(ibendport, ibdevName)
	p.commit()
}

// Customized returns the local ibendport definitions as add commands.
func (p *IbendportRecords) Customized() []string {
	plist, ok := p.list(true)
	if !ok {
		valueError(T("Could not list ibendports"))
	}
	type key struct {
		port int
		name string
	}
	d := map[key]context{}
	var keys []key
	for _, r := range plist {
		if r.con.typ == "reserved_ibendport_t" {
			continue
		}
		k := key{r.port, r.ibdevName}
		if _, ok := d[k]; !ok {
			keys = append(keys, k)
		}
		d[k] = r.con
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].port != keys[j].port {
			return keys[i].port < keys[j].port
		}
		return keys[i].name < keys[j].name
	})
	var l []string
	for _, k := range keys {
		c := d[k]
		if c.mls != "" {
			l = append(l, sprintf("-a -t %s -r '%s' -z %s %d", c.typ, c.mls, k.name, k.port))
		} else {
			l = append(l, sprintf("-a -t %s -z %s %d", c.typ, k.name, k.port))
		}
	}
	return l
}

// List prints the ibendport definitions grouped by type.
func (p *IbendportRecords) List(heading, locallist bool) {
	plist, ok := p.list(locallist)
	if !ok {
		valueError(T("Could not list ibendports"))
	}
	d, keys := groupByType(plist, func(r ibendportRec) typeProto { return typeProto{r.con.typ, r.ibdevName} },
		func(r ibendportRec) string { return sprintf("0x%x", r.port) })
	if len(d) == 0 {
		return
	}
	if heading {
		print(sprintf("%-30s %-18s %s\n", T("SELinux IB End Port Type"), T("IB Device Name"), T("Port Number")))
	}
	for _, k := range keys {
		print(sprintf("%-30s %-18s ", k.typ, k.proto) + strings.Join(d[k], ", "))
	}
}
