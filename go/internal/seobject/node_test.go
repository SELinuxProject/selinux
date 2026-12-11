// SPDX-License-Identifier: GPL-2.0-or-later

package seobject

import (
	"reflect"
	"testing"

	"github.com/SELinuxProject/selinux/go/internal/pyexc"
)

// Expected values come from Python's ipaddress.ip_network().
func TestIPNetwork(t *testing.T) {
	ok := map[string][]any{
		"10.0.0.0/8":           {"10.0.0.0", "255.0.0.0", 4},
		"10.0.0.0/255.255.0.0": {"10.0.0.0", "255.255.0.0", 4},
		"10.0.0.0/0.0.255.255": {"10.0.0.0", "255.255.0.0", 4},
		"fd00::/64":            {"fd00::", "ffff:ffff:ffff:ffff::", 6},
		"fd00::1":              {"fd00::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 6},
		"1.2.3.4":              {"1.2.3.4", "255.255.255.255", 4},
		"::ffff:1.2.3.4":       {"::ffff:1.2.3.4", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 6},
		"fe80::%eth0/64":       {"fe80::%eth0", "ffff:ffff:ffff:ffff::", 6},
		"fe80::1%2":            {"fe80::1%2", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 6},
	}
	for in, want := range ok {
		a, m, v := ipNetwork(in)
		if got := []any{a, m, v}; !reflect.DeepEqual(got, want) {
			t.Errorf("ipNetwork(%q) = %v, want %v", in, got, want)
		}
	}
	bad := map[string]string{
		"10.1.0.1/16":          "10.1.0.1/16 has host bits set",
		"10.0.0.0/33":          "'10.0.0.0/33' does not appear to be an IPv4 or IPv6 network",
		"10.0.0.0/255.0.255.0": "'10.0.0.0/255.0.255.0' does not appear to be an IPv4 or IPv6 network",
		"1.2.3":                "'1.2.3' does not appear to be an IPv4 or IPv6 network",
		"010.0.0.0/8":          "'010.0.0.0/8' does not appear to be an IPv4 or IPv6 network",
		"fe80::1%eth0/64":      "fe80::1%eth0/64 has host bits set",
		"fe80::%a%b/64":        "'fe80::%a%b/64' does not appear to be an IPv4 or IPv6 network",
		"fe80::%/64":           "'fe80::%/64' does not appear to be an IPv4 or IPv6 network",
		"10.0.0.0%eth0/8":      "'10.0.0.0%eth0/8' does not appear to be an IPv4 or IPv6 network",
	}
	for in, want := range bad {
		func() {
			defer func() {
				e, _ := recover().(*pyexc.Exception)
				if e == nil || e.Class != "ValueError" || e.Str != want {
					t.Errorf("ipNetwork(%q): got %v, want ValueError: %s", in, e, want)
				}
			}()
			ipNetwork(in)
		}()
	}
}
