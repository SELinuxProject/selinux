// SPDX-License-Identifier: GPL-2.0-or-later

package gettext

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLanguagesRejectsPaths(t *testing.T) {
	t.Setenv("LANGUAGE", "../../../../tmp/x:cs_CZ:a/b:..:.:de")
	got := languages()
	want := []string{"cs_CZ", "cs", "de"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("languages() = %v, want %v", got, want)
	}
}

// mo builds a little-endian catalogue header with n entries whose
// tables start at oo and to, followed by extra bytes.
func mo(n, oo, to uint32, extra []byte) []byte {
	h := make([]byte, 28)
	binary.LittleEndian.PutUint32(h[0:], 0x950412de)
	binary.LittleEndian.PutUint32(h[8:], n)
	binary.LittleEndian.PutUint32(h[12:], oo)
	binary.LittleEndian.PutUint32(h[16:], to)
	return append(h, extra...)
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// one entry: "a" -> "b"
	le := binary.LittleEndian
	tab := make([]byte, 16)
	le.PutUint32(tab[0:], 1)
	le.PutUint32(tab[4:], 44)
	le.PutUint32(tab[8:], 1)
	le.PutUint32(tab[12:], 45)
	good := mo(1, 28, 36, append(tab, 'a', 'b'))
	if m := load(write("good.mo", good)); !reflect.DeepEqual(m, map[string]string{"a": "b"}) {
		t.Errorf("load(good) = %v", m)
	}
	// tables that do not fit, a huge entry count, an offset that
	// would wrap around in 32-bit arithmetic
	for name, data := range map[string][]byte{
		"count.mo":  mo(0xffffffff, 28, 28, nil),
		"table.mo":  mo(1, 0xfffffff8, 28, make([]byte, 8)),
		"string.mo": mo(1, 28, 28, []byte{0xff, 0xff, 0xff, 0xff, 0x10, 0, 0, 0}),
	} {
		if m := load(write(name, data)); len(m) != 0 {
			t.Errorf("load(%s) = %v, want nothing", name, m)
		}
	}
}
