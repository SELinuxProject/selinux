// SPDX-License-Identifier: GPL-2.0-or-later

package cli

import (
	"reflect"
	"testing"

	"github.com/SELinuxProject/selinux/go/internal/pyexc"
)

// Expected values come from the Python semanage (mkargv, make_args).

func TestMkargv(t *testing.T) {
	tests := map[string][]string{
		"port -a -t http_port_t -p tcp 80":     {"port", "-a", "-t", "http_port_t", "-p", "tcp", "80"},
		"fcontext -a -f a -t t '/srv/x(/.*)?'": {"fcontext", "-a", "-f", "a", "-t", "t", "/srv/x(/.*)?"},
		"user -a -R 'staff_r sysadm_r' x_u":    {"user", "-a", "-R", "staff_r sysadm_r", "x_u"},
		`login -a -s "user_u" n`:               {"login", "-a", "-s", "user_u", "n"},
		"fcontext -a -t t '/a b'":              {"fcontext", "-a", "-t", "t", "/a b"},
		`x 'a''b' "c"`:                         {"x", "a''b", "c"},
	}
	for in, want := range tests {
		if got := mkargv(in); !reflect.DeepEqual(got, want) {
			t.Errorf("mkargv(%q) = %q, want %q", in, got, want)
		}
	}
	func() {
		defer func() {
			e, _ := recover().(*pyexc.Exception)
			want := "Unterminated quote in import data: fcontext -a -t t '/q"
			if e == nil || e.Class != "ValueError" || e.Str != want {
				t.Errorf("unterminated quote: got %v", e)
			}
		}()
		mkargv("fcontext -a -t t '/q")
	}()
}

func TestMakeArgs(t *testing.T) {
	tests := map[string][]string{
		"-o -":              {"export", "-f", "-"},
		"-S targeted -o /x": {"export", "-S", "targeted", "-f", "/x"},
		"-i f -N":           {"import", "-f", "-N"},
		"port -l":           {"port", "-l"},
	}
	for in, want := range tests {
		args := append([]string{"semanage"}, splitSpaces(in)...)
		if got := MakeArgs(args); !reflect.DeepEqual(got, want) {
			t.Errorf("MakeArgs(%q) = %q, want %q", in, got, want)
		}
	}
}

func splitSpaces(s string) []string {
	var r []string
	cur := ""
	for _, c := range s {
		if c == ' ' {
			r = append(r, cur)
			cur = ""
		} else {
			cur += string(c)
		}
	}
	return append(r, cur)
}
