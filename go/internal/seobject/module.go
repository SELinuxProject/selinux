// SPDX-License-Identifier: GPL-2.0-or-later

package seobject

/*
#include <stdlib.h>
#include <stdint.h>
#include <semanage/semanage.h>

static semanage_module_info_t *modinfo_nth(semanage_module_info_t *list, int n)
{
	return semanage_module_list_nth(list, n);
}
*/
import "C"

import (
	"math"
	"os"
	"sort"
	"strings"
	"unsafe"

	"github.com/SELinuxProject/selinux/go/internal/argparse"
)

// ModuleRecords is moduleRecords.
type ModuleRecords struct{ Records }

// NewModuleRecords creates a moduleRecords object.
func NewModuleRecords(args *argparse.Namespace) *ModuleRecords {
	m := &ModuleRecords{}
	m.init(args)
	return m
}

type moduleInfo struct {
	name     string
	enabled  int
	priority int
	langExt  string
}

func (m *ModuleRecords) getAll() []moduleInfo {
	var list *C.semanage_module_info_t
	var n C.int
	if chk(C.semanage_module_list_all(m.sh, &list, &n)) < 0 {
		valueError(T("Could not list SELinux modules"))
	}
	var l []moduleInfo
	for i := 0; i < int(n); i++ {
		mod := C.modinfo_nth(list, C.int(i))
		var name, lang *C.char
		var enabled C.int
		var prio C.uint16_t
		if chk(C.semanage_module_info_get_name(m.sh, mod, &name)) < 0 {
			valueError(T("Could not get module name"))
		}
		if chk(C.semanage_module_info_get_enabled(m.sh, mod, &enabled)) < 0 {
			valueError(T("Could not get module enabled"))
		}
		if chk(C.semanage_module_info_get_priority(m.sh, mod, &prio)) < 0 {
			valueError(T("Could not get module priority"))
		}
		if chk(C.semanage_module_info_get_lang_ext(m.sh, mod, &lang)) < 0 {
			valueError(T("Could not get module lang_ext"))
		}
		l = append(l, moduleInfo{goStr(name), int(enabled), int(prio), goStr(lang)})
	}
	for i := 0; i < int(n); i++ {
		C.semanage_module_info_datum_destroy(C.modinfo_nth(list, C.int(i)))
	}
	C.free(unsafe.Pointer(list))
	// name order, higher priorities first (two stable sorts, as in
	// Python)
	sort.SliceStable(l, func(i, j int) bool { return l[i].langExt > l[j].langExt })
	sort.SliceStable(l, func(i, j int) bool { return l[i].name < l[j].name })
	return l
}

// Customized lists the disabled modules.
func (m *ModuleRecords) Customized() []string {
	var l []string
	for _, t := range m.getAll() {
		if t.enabled == 0 {
			l = append(l, "-d "+t.name)
		}
	}
	return l
}

// List prints the modules.
func (m *ModuleRecords) List(heading, locallist bool) {
	all := m.getAll()
	if len(all) == 0 {
		return
	}
	if heading {
		print(sprintf("\n%-25s %-9s %s\n", T("Module Name"), T("Priority"), T("Language")))
	}
	for _, t := range all {
		disabled := ""
		if t.enabled == 0 {
			disabled = T("Disabled")
		} else if locallist {
			continue
		}
		print(sprintf("%-25s %-9d %-5s %s", t.name, t.priority, t.langExt, disabled))
	}
}

// Add installs a module file.
func (m *ModuleRecords) Add(file string, priority int) {
	if _, err := os.Stat(file); err != nil {
		valueError(T("Module does not exist: %s "), file)
	}
	swigInt("semanage_set_default_priority", 2, "uint16_t", int64(priority), 0, math.MaxUint16)
	if chk(C.semanage_set_default_priority(m.sh, C.uint16_t(priority))) < 0 {
		valueError(T("Invalid priority %d (needs to be between 1 and 999)"), priority)
	}
	var a arena
	defer a.free()
	if chk(C.semanage_module_install_file(m.sh, a.s(file))) >= 0 {
		m.commit()
	}
}

// SetEnabled enables or disables modules (a space separated list).
func (m *ModuleRecords) SetEnabled(module string, enable bool) {
	for _, name := range strings.Fields(module) {
		var key *C.semanage_module_key_t
		if chk(C.semanage_module_key_create(m.sh, &key)) < 0 {
			valueError(T("Could not create module key"))
		}
		var a arena
		if chk(C.semanage_module_key_set_name(m.sh, key, a.s(name))) < 0 {
			valueError(T("Could not set module key name"))
		}
		a.free()
		e := C.int(0)
		if enable {
			e = 1
		}
		if chk(C.semanage_module_set_enabled(m.sh, key, e)) < 0 {
			if enable {
				valueError(T("Could not enable module %s"), name)
			}
			valueError(T("Could not disable module %s"), name)
		}
		C.semanage_module_key_destroy(m.sh, key)
		C.free(unsafe.Pointer(key))
	}
	m.commit()
}

// Delete removes modules (a space separated list).
func (m *ModuleRecords) Delete(module string, priority int) {
	swigInt("semanage_set_default_priority", 2, "uint16_t", int64(priority), 0, math.MaxUint16)
	if chk(C.semanage_set_default_priority(m.sh, C.uint16_t(priority))) < 0 {
		valueError(T("Invalid priority %d (needs to be between 1 and 999)"), priority)
	}
	for _, name := range strings.Fields(module) {
		var a arena
		rc := chk(C.semanage_module_remove(m.sh, a.s(name)))
		a.free()
		if rc < 0 && rc != -2 {
			valueError(T("Could not remove module %s (remove failed)"), name)
		}
	}
	m.commit()
}

// Deleteall enables all disabled modules.
func (m *ModuleRecords) Deleteall() {
	for _, t := range m.getAll() {
		if t.enabled == 0 {
			m.SetEnabled(t.name, true)
		}
	}
}

// DontauditClass is dontauditClass.
type DontauditClass struct{ Records }

// NewDontaudit creates a dontauditClass object.
func NewDontaudit(args *argparse.Namespace) *DontauditClass {
	d := &DontauditClass{}
	d.init(args)
	return d
}

// Toggle turns the dontaudit rules on or off.
func (d *DontauditClass) Toggle(dontaudit string) {
	if dontaudit != "on" && dontaudit != "off" {
		valueError(T("dontaudit requires either 'on' or 'off'"))
	}
	d.begin()
	v := C.int(0)
	if dontaudit == "off" {
		v = 1
	}
	C.semanage_set_disable_dontaudit(d.sh, v)
	d.commit()
}

// PermissiveRecords is permissiveRecords.
type PermissiveRecords struct{ Records }

// NewPermissiveRecords creates a permissiveRecords object.
func NewPermissiveRecords(args *argparse.Namespace) *PermissiveRecords {
	p := &PermissiveRecords{}
	p.init(args)
	return p
}

func (p *PermissiveRecords) getAll() []string {
	var list *C.semanage_module_info_t
	var n C.int
	if chk(C.semanage_module_list(p.sh, &list, &n)) < 0 {
		valueError(T("Could not list SELinux modules"))
	}
	var l []string
	for i := 0; i < int(n); i++ {
		mod := C.modinfo_nth(list, C.int(i))
		name := goStr(C.semanage_module_get_name(mod))
		if strings.HasPrefix(name, "permissive_") {
			l = append(l, strings.SplitN(name, "permissive_", 3)[1])
		}
	}
	for i := 0; i < int(n); i++ {
		C.semanage_module_info_datum_destroy(C.modinfo_nth(list, C.int(i)))
	}
	C.free(unsafe.Pointer(list))
	return l
}

// Customized lists the permissive domains as add commands.
func (p *PermissiveRecords) Customized() []string {
	all := p.getAll()
	sort.Strings(all)
	l := make([]string, 0, len(all))
	for _, x := range all {
		l = append(l, "-a "+x)
	}
	return l
}

// List prints the builtin and customized permissive types.
func (p *PermissiveRecords) List(heading bool) {
	all := getPolicy().PermissiveTypes()
	if len(all) == 0 {
		return
	}
	if heading {
		print(sprintf("\n%-25s\n", T("Builtin Permissive Types")))
	}
	customized := p.getAll()
	for _, t := range all {
		if !contains(customized, t) {
			print(t)
		}
	}
	if len(customized) == 0 {
		return
	}
	if heading {
		print(sprintf("\n%-25s\n", T("Customized Permissive Types")))
	}
	for _, t := range customized {
		print(t)
	}
}

// Add makes a domain permissive with a generated CIL module.
func (p *PermissiveRecords) Add(typ string) {
	name := "permissive_" + typ
	modtxt := "(typepermissive " + typ + ")"
	var a arena
	defer a.free()
	data := C.CBytes([]byte(modtxt))
	defer C.free(data)
	rc := chk(C.semanage_module_install(p.sh, (*C.char)(data), C.size_t(len(modtxt)), a.s(name), a.s("cil")))
	if rc >= 0 {
		p.commit()
	}
	if rc < 0 {
		valueError(T("Could not set permissive domain %s (module installation failed)"), name)
	}
}

// Delete removes permissive domains (a space separated list).
func (p *PermissiveRecords) Delete(name string) {
	for _, n := range strings.Fields(name) {
		var a arena
		rc := chk(C.semanage_module_remove(p.sh, a.s("permissive_"+n)))
		a.free()
		if rc < 0 {
			valueError(T("Could not remove permissive domain %s (remove failed)"), name)
		}
	}
	p.commit()
}

// Deleteall removes all customized permissive domains.
func (p *PermissiveRecords) Deleteall() {
	l := p.getAll()
	if len(l) > 0 {
		p.Delete(strings.Join(l, " "))
	}
}
