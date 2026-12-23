// SPDX-License-Identifier: GPL-2.0-or-later

package pyfmt

import (
	"math"
	"syscall"
	"testing"
)

func TestRepr(t *testing.T) {
	tests := map[string]string{
		"abc":    `'abc'`,
		"it's":   `"it's"`,
		`a'b"c`:  `'a\'b"c'`,
		"a\tb\n": `'a\tb\n'`,
		"\x01":   `'\x01'`,
		"č":      `'č'`,
		"back\\": `'back\\'`,
		" x":     `'\xa0x'`,
	}
	for in, want := range tests {
		if got := Repr(in); got != want {
			t.Errorf("Repr(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestInt(t *testing.T) {
	ok := []struct {
		s    string
		base int
		want int64
	}{
		{"80", 10, 80}, {" 80\n", 10, 80}, {"+80", 10, 80}, {"-1", 10, -1},
		{"8_0", 10, 80}, {"0080", 10, 80}, {"0x10", 0, 16}, {"0X_1f", 0, 31},
		{"0o17", 0, 15}, {"0b11", 0, 3}, {"0", 0, 0}, {"00", 0, 0},
		{"99999999999999999999999", 10, math.MaxInt64},
	}
	for _, tc := range ok {
		got, err := Int(tc.s, tc.base)
		if err != nil || got != tc.want {
			t.Errorf("Int(%q, %d) = %d, %v; want %d", tc.s, tc.base, got, err, tc.want)
		}
	}
	bad := []struct {
		s    string
		base int
		msg  string
	}{
		{"abc", 10, "invalid literal for int() with base 10: 'abc'"},
		{"", 10, "invalid literal for int() with base 10: ''"},
		{"8__0", 10, "invalid literal for int() with base 10: '8__0'"},
		{"_8", 10, "invalid literal for int() with base 10: '_8'"},
		{"0x10", 10, "invalid literal for int() with base 10: '0x10'"},
		{"010", 0, "invalid literal for int() with base 0: '010'"},
		{"1.5", 10, "invalid literal for int() with base 10: '1.5'"},
	}
	for _, tc := range bad {
		_, err := Int(tc.s, tc.base)
		if err == nil || err.Error() != tc.msg {
			t.Errorf("Int(%q, %d) error %v, want %q", tc.s, tc.base, err, tc.msg)
		}
	}
}

func TestTruthy(t *testing.T) {
	for _, v := range []any{nil, false, "", None, 0, []string{}} {
		if Truthy(v) {
			t.Errorf("Truthy(%#v) = true", v)
		}
	}
	for _, v := range []any{true, "x", 1, []string{"a"}} {
		if !Truthy(v) {
			t.Errorf("Truthy(%#v) = false", v)
		}
	}
	if Display("Type "+None+" is invalid") != "Type None is invalid" {
		t.Error("Display does not replace None")
	}
}

func TestOSError(t *testing.T) {
	e := &OSError{Errno: syscall.ENOENT, Filename: "/x", HasFile: true}
	if e.Class() != "FileNotFoundError" || e.Error() != "[Errno 2] No such file or directory: '/x'" {
		t.Errorf("got %s %s", e.Class(), e.Error())
	}
}
