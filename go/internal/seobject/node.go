// SPDX-License-Identifier: GPL-2.0-or-later

package seobject

/*
#include <stdlib.h>
#include <semanage/semanage.h>
*/
import "C"

import (
	"math/bits"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"unsafe"

	"github.com/SELinuxProject/selinux/go/internal/argparse"
	"github.com/SELinuxProject/selinux/go/internal/pyfmt"
)

// ipNetwork is Python's ipaddress.ip_network(address) (strict); it
// returns the network address, the netmask and the IP version.
func ipNetwork(address string) (string, string, int) {
	fail := func() {
		valueError("%s does not appear to be an IPv4 or IPv6 network", pyfmt.Repr(address))
	}
	addrPart, maskPart, hasMask := strings.Cut(address, "/")
	if strings.Count(address, "/") > 1 {
		fail()
	}
	a, err := netip.ParseAddr(addrPart)
	if err != nil {
		fail()
	}
	maxBits := a.BitLen()
	prefix := maxBits
	if hasMask {
		if n, err := strconv.Atoi(maskPart); err == nil && maskPart != "" && strings.Trim(maskPart, "0123456789") == "" {
			if n < 0 || n > maxBits {
				fail()
			}
			prefix = n
		} else if a.Is4() {
			m, err := netip.ParseAddr(maskPart)
			if err != nil || !m.Is4() {
				fail()
			}
			b := m.As4()
			v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
			switch {
			case bits.LeadingZeros32(^v) == bits.OnesCount32(v):
				// netmask
				prefix = bits.OnesCount32(v)
			case bits.TrailingZeros32(^v) == bits.OnesCount32(v):
				// hostmask
				prefix = 32 - bits.OnesCount32(v)
			default:
				fail()
			}
		} else {
			fail()
		}
	}
	// Like ipaddress (Python 3.9 and later), keep an IPv6 scope ID: it
	// is part of str(network_address). Python rejects a "%" in it.
	zone := a.Zone()
	if strings.Contains(zone, "%") {
		fail()
	}
	a = a.WithZone("")
	pfx := netip.PrefixFrom(a, prefix)
	if pfx.Masked().Addr() != a {
		valueError("%s has host bits set", address)
	}
	var mask netip.Addr
	if a.Is4() {
		v := uint32(0)
		if prefix > 0 {
			v = ^uint32(0) << (32 - prefix)
		}
		mask = netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
		return a.String(), mask.String(), 4
	}
	var m [16]byte
	for i := 0; i < prefix; i++ {
		m[i/8] |= 0x80 >> (i % 8)
	}
	mask = netip.AddrFrom16(m)
	return a.WithZone(zone).String(), mask.String(), 6
}

// NodeRecords is nodeRecords.
type NodeRecords struct {
	Records
	protocol   []string
	validTypes []string
}

// NewNodeRecords creates a nodeRecords object.
func NewNodeRecords(args *argparse.Namespace) *NodeRecords {
	n := &NodeRecords{protocol: []string{"ipv4", "ipv6"}}
	n.init(args)
	n.validTypes = attributeTypes("node_type")
	return n
}

func (n *NodeRecords) validate(addr, mask, protocol string) (string, string, int, string) {
	newaddr, newmask := addr, mask
	if addr == "" {
		valueError(T("Node Address is required"))
	}
	if len(mask) == 0 || mask[0] == '/' {
		var version int
		newaddr, newmask, version = ipNetwork(addr + mask)
		protocol = "ipv" + strconv.Itoa(version)
	}
	newprotocol := -1
	for i, p := range n.protocol {
		if p == protocol {
			newprotocol = i
		}
	}
	if newprotocol < 0 {
		valueError(T("Unknown or missing protocol"))
	}
	auditProto, ok := protoNumber(protocol)
	if !ok {
		if protocol == "ipv4" {
			auditProto = 4 // IPPROTO_IPIP, as Fedora's /etc/protocols
		} else {
			valueError(T("Unknown or missing protocol"))
		}
	}
	return newaddr, newmask, newprotocol, strconv.Itoa(auditProto)
}

func (n *NodeRecords) nodeKey(addr, mask string, proto int) *C.semanage_node_key_t {
	var a arena
	defer a.free()
	var k *C.semanage_node_key_t
	if chk(C.semanage_node_key_create(n.sh, a.s(addr), a.s(mask), C.int(proto), &k)) < 0 {
		valueError(T("Could not create key for %s"), addr)
	}
	return k
}

func (n *NodeRecords) add(addr, mask, proto, serange, ctype string) {
	addr, mask, protoN, auditProto := n.validate(addr, mask, proto)
	if isMLS == 1 {
		if serange == "" {
			serange = "s0"
		} else {
			serange = untranslate(serange, true)
		}
	}
	if ctype == "" {
		valueError(T("SELinux node type is required"))
	}
	ctype = realTypeName(ctype)
	if !contains(n.validTypes, ctype) {
		valueError(T("Type %s is invalid, must be a node type"), ctype)
	}
	k := n.nodeKey(addr, mask, protoN)
	var node *C.semanage_node_t
	if chk(C.semanage_node_create(n.sh, &node)) < 0 {
		valueError(T("Could not create addr for %s"), addr)
	}
	C.semanage_node_set_proto(node, C.int(protoN))
	var a arena
	defer a.free()
	chk(C.semanage_node_set_addr(n.sh, node, C.int(protoN), a.s(addr)))
	var con *C.semanage_context_t
	if chk(C.semanage_context_create(n.sh, &con)) < 0 {
		valueError(T("Could not create context for %s"), addr)
	}
	if chk(C.semanage_node_set_mask(n.sh, node, C.int(protoN), a.s(mask))) < 0 {
		valueError(T("Could not set mask for %s"), addr)
	}
	if chk(C.semanage_context_set_user(n.sh, con, a.s("system_u"))) < 0 {
		valueError(T("Could not set user in addr context for %s"), addr)
	}
	if chk(C.semanage_context_set_role(n.sh, con, a.s("object_r"))) < 0 {
		valueError(T("Could not set role in addr context for %s"), addr)
	}
	if chk(C.semanage_context_set_type(n.sh, con, a.s(ctype))) < 0 {
		valueError(T("Could not set type in addr context for %s"), addr)
	}
	if isMLS == 1 && serange != "" {
		if chk(C.semanage_context_set_mls(n.sh, con, a.s(serange))) < 0 {
			valueError(T("Could not set mls fields in addr context for %s"), addr)
		}
	}
	if chk(C.semanage_node_set_con(n.sh, node, con)) < 0 {
		valueError(T("Could not set addr context for %s"), addr)
	}
	if chk(C.semanage_node_modify_local(n.sh, k, node)) < 0 {
		valueError(T("Could not add addr %s"), addr)
	}
	C.semanage_context_free(con)
	C.semanage_node_key_free(k)
	C.semanage_node_free(node)
	n.mylog.logChange(sprintf("resrc=node op=add laddr=%s netmask=%s proto=%s tcontext=%s:%s:%s:%s", addr, mask, auditProto, "system_u", "object_r", ctype, serange))
}

// Add adds a node definition (or modifies an existing one).
func (n *NodeRecords) Add(addr, mask, proto, serange, ctype string) {
	n.begin()
	if n.exists(addr, mask, proto) {
		print(sprintf(T("Addr %s already defined, modifying instead"), addr))
		n.modify(addr, mask, proto, serange, ctype)
	} else {
		n.add(addr, mask, proto, serange, ctype)
	}
	n.commit()
}

func (n *NodeRecords) exists(addr, mask, proto string) bool {
	addr, mask, protoN, _ := n.validate(addr, mask, proto)
	k := n.nodeKey(addr, mask, protoN)
	var exists C.int
	if chk(C.semanage_node_exists(n.sh, k, &exists)) < 0 {
		valueError(T("Could not check if addr %s is defined"), addr)
	}
	C.semanage_node_key_free(k)
	return exists != 0
}

func (n *NodeRecords) modify(addr, mask, proto, serange, setype string) {
	addr, mask, protoN, auditProto := n.validate(addr, mask, proto)
	if serange == "" && setype == "" {
		valueError(T("Requires setype or serange"))
	}
	setype = realTypeName(setype)
	if truthy(setype) && !contains(n.validTypes, setype) {
		valueError(T("Type %s is invalid, must be a node type"), setype)
	}
	k := n.nodeKey(addr, mask, protoN)
	var exists C.int
	if chk(C.semanage_node_exists(n.sh, k, &exists)) < 0 {
		valueError(T("Could not check if addr %s is defined"), addr)
	}
	if exists == 0 {
		valueError(T("Addr %s is not defined"), addr)
	}
	var node *C.semanage_node_t
	if chk(C.semanage_node_query(n.sh, k, &node)) < 0 {
		valueError(T("Could not query addr %s"), addr)
	}
	con := C.semanage_node_get_con(node)
	var a arena
	defer a.free()
	if isMLS == 1 && serange != "" {
		chk(C.semanage_context_set_mls(n.sh, con, a.s(untranslate(serange, true))))
	}
	if truthy(setype) {
		chk(C.semanage_context_set_type(n.sh, con, a.s(setype)))
	}
	if chk(C.semanage_node_modify_local(n.sh, k, node)) < 0 {
		valueError(T("Could not modify addr %s"), addr)
	}
	C.semanage_node_key_free(k)
	C.semanage_node_free(node)
	n.mylog.logChange(sprintf("resrc=node op=modify laddr=%s netmask=%s proto=%s tcontext=%s:%s:%s:%s", addr, mask, auditProto, "system_u", "object_r", setype, serange))
}

// Modify modifies a node definition.
func (n *NodeRecords) Modify(addr, mask, proto, serange, setype string) {
	n.begin()
	n.modify(addr, mask, proto, serange, setype)
	n.commit()
}

func (n *NodeRecords) delete(addr, mask, proto string) {
	addr, mask, protoN, auditProto := n.validate(addr, mask, proto)
	k := n.nodeKey(addr, mask, protoN)
	var exists C.int
	if chk(C.semanage_node_exists(n.sh, k, &exists)) < 0 {
		valueError(T("Could not check if addr %s is defined"), addr)
	}
	if exists == 0 {
		valueError(T("Addr %s is not defined"), addr)
	}
	if chk(C.semanage_node_exists_local(n.sh, k, &exists)) < 0 {
		valueError(T("Could not check if addr %s is defined"), addr)
	}
	if exists == 0 {
		valueError(T("Addr %s is defined in policy, cannot be deleted"), addr)
	}
	if chk(C.semanage_node_del_local(n.sh, k)) < 0 {
		valueError(T("Could not delete addr %s"), addr)
	}
	C.semanage_node_key_free(k)
	n.mylog.logChange(sprintf("resrc=node op=delete laddr=%s netmask=%s proto=%s", addr, mask, auditProto))
}

// Delete deletes a node definition.
func (n *NodeRecords) Delete(addr, mask, proto string) {
	n.begin()
	n.delete(addr, mask, proto)
	n.commit()
}

type nodeRec struct {
	addr, mask, proto string
	con               context
}

func (n *NodeRecords) list(local bool, errmsg string) []nodeRec {
	var recs **C.semanage_node_t
	var cnt C.uint
	var rc C.int
	if local {
		rc = chk(C.semanage_node_list_local(n.sh, &recs, &cnt))
	} else {
		rc = chk(C.semanage_node_list(n.sh, &recs, &cnt))
	}
	if rc < 0 {
		valueError(errmsg)
	}
	var res []nodeRec
	if cnt > 0 {
		for _, r := range unsafe.Slice(recs, int(cnt)) {
			var addr, mask *C.char
			chk(C.semanage_node_get_addr(n.sh, r, &addr))
			chk(C.semanage_node_get_mask(n.sh, r, &mask))
			proto := int(chk(C.semanage_node_get_proto(r)))
			ps := ""
			if proto >= 0 && proto < len(n.protocol) {
				ps = n.protocol[proto]
			}
			res = append(res, nodeRec{goStr(addr), goStr(mask), ps, readContext(C.semanage_node_get_con(r))})
			C.free(unsafe.Pointer(addr))
			C.free(unsafe.Pointer(mask))
			C.semanage_node_free(r)
		}
	}
	C.free(unsafe.Pointer(recs))
	return res
}

// Deleteall deletes all local node definitions.
func (n *NodeRecords) Deleteall() {
	nlist := n.list(true, T("Could not deleteall node mappings"))
	n.begin()
	for _, r := range nlist {
		n.delete(r.addr, r.mask, r.proto)
	}
	n.commit()
}

type nodeKey struct{ addr, mask, proto string }

func (n *NodeRecords) getAll(local bool) (map[nodeKey]context, []nodeKey) {
	d := map[nodeKey]context{}
	var keys []nodeKey
	for _, r := range n.list(local, T("Could not list addrs")) {
		k := nodeKey{r.addr, r.mask, r.proto}
		if _, ok := d[k]; !ok {
			keys = append(keys, k)
		}
		d[k] = r.con
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.addr != b.addr {
			return a.addr < b.addr
		}
		if a.mask != b.mask {
			return a.mask < b.mask
		}
		return a.proto < b.proto
	})
	return d, keys
}

// Customized returns the local node definitions as add commands.
func (n *NodeRecords) Customized() []string {
	var l []string
	d, keys := n.getAll(true)
	for _, k := range keys {
		c := d[k]
		if c.mls != "" {
			l = append(l, sprintf("-a -M %s -p %s -t %s -r '%s' %s", k.mask, k.proto, c.typ, c.mls, k.addr))
		} else {
			l = append(l, sprintf("-a -M %s -p %s -t %s %s", k.mask, k.proto, c.typ, k.addr))
		}
	}
	return l
}

// List prints the node definitions.
func (n *NodeRecords) List(heading, locallist bool) {
	d, keys := n.getAll(locallist)
	if len(d) == 0 {
		return
	}
	if heading {
		print(sprintf("%-18s %-18s %-5s %-5s\n", "IP Address", "Netmask", "Protocol", "Context"))
	}
	for _, k := range keys {
		c := d[k]
		if isMLS != 0 {
			print(sprintf("%-18s %-18s %-5s %s:%s:%s:%s ", k.addr, k.mask, k.proto, c.user, c.role, c.typ, translate(c.mls, false)))
		} else {
			print(sprintf("%-18s %-18s %-5s %s:%s:%s ", k.addr, k.mask, k.proto, c.user, c.role, c.typ))
		}
	}
}

// ---------------------------------------------------------------------
// interfaceRecords

// InterfaceRecords is interfaceRecords.
type InterfaceRecords struct{ Records }

// NewInterfaceRecords creates an interfaceRecords object.
func NewInterfaceRecords(args *argparse.Namespace) *InterfaceRecords {
	i := &InterfaceRecords{}
	i.init(args)
	return i
}

func (i *InterfaceRecords) ifaceKey(name string) *C.semanage_iface_key_t {
	var a arena
	defer a.free()
	var k *C.semanage_iface_key_t
	if chk(C.semanage_iface_key_create(i.sh, a.s(name), &k)) < 0 {
		valueError(T("Could not create key for %s"), name)
	}
	return k
}

func (i *InterfaceRecords) add(iface, serange, ctype string) {
	if isMLS == 1 {
		if serange == "" {
			serange = "s0"
		} else {
			serange = untranslate(serange, true)
		}
	}
	if ctype == "" {
		valueError(T("SELinux Type is required"))
	}
	k := i.ifaceKey(iface)
	var rec *C.semanage_iface_t
	if chk(C.semanage_iface_create(i.sh, &rec)) < 0 {
		valueError(T("Could not create interface for %s"), iface)
	}
	var a arena
	defer a.free()
	chk(C.semanage_iface_set_name(i.sh, rec, a.s(iface)))
	var con *C.semanage_context_t
	if chk(C.semanage_context_create(i.sh, &con)) < 0 {
		valueError(T("Could not create context for %s"), iface)
	}
	if chk(C.semanage_context_set_user(i.sh, con, a.s("system_u"))) < 0 {
		valueError(T("Could not set user in interface context for %s"), iface)
	}
	if chk(C.semanage_context_set_role(i.sh, con, a.s("object_r"))) < 0 {
		valueError(T("Could not set role in interface context for %s"), iface)
	}
	if chk(C.semanage_context_set_type(i.sh, con, a.s(ctype))) < 0 {
		valueError(T("Could not set type in interface context for %s"), iface)
	}
	if isMLS == 1 && serange != "" {
		if chk(C.semanage_context_set_mls(i.sh, con, a.s(serange))) < 0 {
			valueError(T("Could not set mls fields in interface context for %s"), iface)
		}
	}
	if chk(C.semanage_iface_set_ifcon(i.sh, rec, con)) < 0 {
		valueError(T("Could not set interface context for %s"), iface)
	}
	if chk(C.semanage_iface_set_msgcon(i.sh, rec, con)) < 0 {
		valueError(T("Could not set message context for %s"), iface)
	}
	if chk(C.semanage_iface_modify_local(i.sh, k, rec)) < 0 {
		valueError(T("Could not add interface %s"), iface)
	}
	C.semanage_context_free(con)
	C.semanage_iface_key_free(k)
	C.semanage_iface_free(rec)
	i.mylog.logChange(sprintf("resrc=interface op=add netif=%s tcontext=%s:%s:%s:%s", iface, "system_u", "object_r", ctype, serange))
}

// Add adds an interface definition (or modifies an existing one).
func (i *InterfaceRecords) Add(iface, serange, ctype string) {
	i.begin()
	if i.exists(iface) {
		print(sprintf(T("Interface %s already defined, modifying instead"), iface))
		i.modify(iface, serange, ctype)
	} else {
		i.add(iface, serange, ctype)
	}
	i.commit()
}

func (i *InterfaceRecords) exists(iface string) bool {
	k := i.ifaceKey(iface)
	var exists C.int
	if chk(C.semanage_iface_exists(i.sh, k, &exists)) < 0 {
		valueError(T("Could not check if interface %s is defined"), iface)
	}
	C.semanage_iface_key_free(k)
	return exists != 0
}

func (i *InterfaceRecords) modify(iface, serange, setype string) {
	if serange == "" && setype == "" {
		valueError(T("Requires setype or serange"))
	}
	k := i.ifaceKey(iface)
	var exists C.int
	if chk(C.semanage_iface_exists(i.sh, k, &exists)) < 0 {
		valueError(T("Could not check if interface %s is defined"), iface)
	}
	if exists == 0 {
		valueError(T("Interface %s is not defined"), iface)
	}
	var rec *C.semanage_iface_t
	if chk(C.semanage_iface_query(i.sh, k, &rec)) < 0 {
		valueError(T("Could not query interface %s"), iface)
	}
	con := C.semanage_iface_get_ifcon(rec)
	var a arena
	defer a.free()
	if isMLS == 1 && serange != "" {
		chk(C.semanage_context_set_mls(i.sh, con, a.s(untranslate(serange, true))))
	}
	if truthy(setype) {
		chk(C.semanage_context_set_type(i.sh, con, a.s(setype)))
	}
	if chk(C.semanage_iface_modify_local(i.sh, k, rec)) < 0 {
		valueError(T("Could not modify interface %s"), iface)
	}
	C.semanage_iface_key_free(k)
	C.semanage_iface_free(rec)
	i.mylog.logChange(sprintf("resrc=interface op=modify netif=%s tcontext=%s:%s:%s:%s", iface, "system_u", "object_r", setype, serange))
}

// Modify modifies an interface definition.
func (i *InterfaceRecords) Modify(iface, serange, setype string) {
	i.begin()
	i.modify(iface, serange, setype)
	i.commit()
}

func (i *InterfaceRecords) delete(iface string) {
	k := i.ifaceKey(iface)
	var exists C.int
	if chk(C.semanage_iface_exists(i.sh, k, &exists)) < 0 {
		valueError(T("Could not check if interface %s is defined"), iface)
	}
	if exists == 0 {
		valueError(T("Interface %s is not defined"), iface)
	}
	if chk(C.semanage_iface_exists_local(i.sh, k, &exists)) < 0 {
		valueError(T("Could not check if interface %s is defined"), iface)
	}
	if exists == 0 {
		valueError(T("Interface %s is defined in policy, cannot be deleted"), iface)
	}
	if chk(C.semanage_iface_del_local(i.sh, k)) < 0 {
		valueError(T("Could not delete interface %s"), iface)
	}
	C.semanage_iface_key_free(k)
	i.mylog.logChange("resrc=interface op=delete netif=" + iface)
}

// Delete deletes an interface definition.
func (i *InterfaceRecords) Delete(iface string) {
	i.begin()
	i.delete(iface)
	i.commit()
}

type ifaceRec struct {
	name string
	con  context
}

func (i *InterfaceRecords) list(local bool, errmsg string) []ifaceRec {
	var recs **C.semanage_iface_t
	var cnt C.uint
	var rc C.int
	if local {
		rc = chk(C.semanage_iface_list_local(i.sh, &recs, &cnt))
	} else {
		rc = chk(C.semanage_iface_list(i.sh, &recs, &cnt))
	}
	if rc < 0 {
		valueError(errmsg)
	}
	var res []ifaceRec
	if cnt > 0 {
		for _, r := range unsafe.Slice(recs, int(cnt)) {
			res = append(res, ifaceRec{goStr(C.semanage_iface_get_name(r)), readContext(C.semanage_iface_get_ifcon(r))})
			C.semanage_iface_free(r)
		}
	}
	C.free(unsafe.Pointer(recs))
	return res
}

// Deleteall deletes all local interface definitions.
func (i *InterfaceRecords) Deleteall() {
	ulist := i.list(true, T("Could not delete all interface  mappings"))
	i.begin()
	for _, r := range ulist {
		i.delete(r.name)
	}
	i.commit()
}

func (i *InterfaceRecords) getAll(local bool) map[string]context {
	d := map[string]context{}
	for _, r := range i.list(local, T("Could not list interfaces")) {
		d[r.name] = r.con
	}
	return d
}

// Customized returns the local interface definitions as add commands.
func (i *InterfaceRecords) Customized() []string {
	var l []string
	d := i.getAll(true)
	for _, k := range sortedKeys(d) {
		c := d[k]
		if c.mls != "" {
			l = append(l, sprintf("-a -t %s -r '%s' %s", c.typ, c.mls, k))
		} else {
			l = append(l, sprintf("-a -t %s %s", c.typ, k))
		}
	}
	return l
}

// List prints the interface definitions.
func (i *InterfaceRecords) List(heading, locallist bool) {
	d := i.getAll(locallist)
	if len(d) == 0 {
		return
	}
	if heading {
		print(sprintf("%-30s %s\n", T("SELinux Interface"), T("Context")))
	}
	for _, k := range sortedKeys(d) {
		c := d[k]
		if isMLS != 0 {
			print(sprintf("%-30s %s:%s:%s:%s ", k, c.user, c.role, c.typ, translate(c.mls, false)))
		} else {
			print(sprintf("%-30s %s:%s:%s ", k, c.user, c.role, c.typ))
		}
	}
}
