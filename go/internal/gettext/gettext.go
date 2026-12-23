// SPDX-License-Identifier: GPL-2.0-or-later

// Package gettext translates messages with the "selinux-python" message
// catalogues that the Python tools use, picking the language the way
// Python's gettext.translation() does.
package gettext

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	domain    = "selinux-python"
	localeDir = "/usr/share/locale"
)

var (
	once     sync.Once
	catalogs []map[string]string
)

func languages() []string {
	var langs []string
	for _, env := range []string{"LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(env); v != "" {
			langs = strings.Split(v, ":")
			break
		}
	}
	if len(langs) == 0 {
		langs = []string{"C"}
	}
	var res []string
	for _, l := range langs {
		if l == "C" {
			break
		}
		// The locale variables are kept by sudo, so do not let
		// them name a catalogue outside localeDir (glibc ignores
		// such names too; Python's gettext does not).
		if l == "" || strings.Contains(l, "/") || l == "." || l == ".." {
			continue
		}
		for _, e := range expand(l) {
			found := false
			for _, r := range res {
				if r == e {
					found = true
				}
			}
			if !found {
				res = append(res, e)
			}
		}
	}
	return res
}

// expand is a simplified gettext._expand_lang().
func expand(loc string) []string {
	modifier, codeset, territory := "", "", ""
	if i := strings.Index(loc, "@"); i >= 0 {
		modifier, loc = loc[i:], loc[:i]
	}
	if i := strings.Index(loc, "."); i >= 0 {
		codeset, loc = loc[i:], loc[:i]
	}
	if i := strings.Index(loc, "_"); i >= 0 {
		territory, loc = loc[i:], loc[:i]
	}
	var res []string
	for mask := 7; mask >= 0; mask-- {
		v := loc
		if mask&4 != 0 {
			if territory == "" {
				continue
			}
			v += territory
		}
		if mask&2 != 0 {
			if codeset == "" {
				continue
			}
			v += codeset
		}
		if mask&1 != 0 {
			if modifier == "" {
				continue
			}
			v += modifier
		}
		res = append(res, v)
	}
	return res
}

func load(path string) map[string]string {
	data, err := os.ReadFile(path)
	if err != nil || len(data) < 28 {
		return nil
	}
	var bo binary.ByteOrder = binary.LittleEndian
	switch bo.Uint32(data) {
	case 0x950412de:
	case 0xde120495:
		bo = binary.BigEndian
	default:
		return nil
	}
	// All offsets and lengths are checked in uint64, which cannot
	// overflow for 32-bit values, before they are used as indexes.
	size := uint64(len(data))
	n := uint64(bo.Uint32(data[8:]))
	oo := uint64(bo.Uint32(data[12:]))
	to := uint64(bo.Uint32(data[16:]))
	if oo+8*n > size || to+8*n > size {
		return nil
	}
	str := func(table, i uint64) (string, bool) {
		off := table + 8*i
		l := uint64(bo.Uint32(data[off:]))
		o := uint64(bo.Uint32(data[off+4:]))
		if o+l > size {
			return "", false
		}
		return string(data[o : o+l]), true
	}
	m := map[string]string{}
	for i := uint64(0); i < n; i++ {
		k, ok1 := str(oo, i)
		v, ok2 := str(to, i)
		if !ok1 || !ok2 {
			continue
		}
		if j := strings.IndexByte(k, 0); j >= 0 {
			k = k[:j]
			if j := strings.IndexByte(v, 0); j >= 0 {
				v = v[:j]
			}
		}
		m[k] = v
	}
	return m
}

func setup() {
	for _, l := range languages() {
		if c := load(filepath.Join(localeDir, l, "LC_MESSAGES", domain+".mo")); c != nil {
			catalogs = append(catalogs, c)
		}
	}
}

// T translates a message.
func T(msg string) string {
	once.Do(setup)
	for _, c := range catalogs {
		if t, ok := c[msg]; ok && t != "" {
			return t
		}
	}
	return msg
}
