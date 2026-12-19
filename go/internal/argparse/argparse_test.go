// SPDX-License-Identifier: GPL-2.0-or-later

package argparse

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/SELinuxProject/selinux/go/internal/pyexc"
	"github.com/SELinuxProject/selinux/go/internal/pyio"
)

// The expected values below were produced with CPython 3.13's argparse.

func testParser() *Parser {
	p := New("prog", "", "")
	sub := p.AddSubparsers("subcommand", true)
	sp := sub.AddParser("port", "", "Manage ports")
	sp.Add(&Action{Opts: []string{"-C", "--locallist"}, Dest: "locallist", Kind: StoreTrue})
	sp.Add(&Action{Opts: []string{"-n", "--noheading"}, Dest: "noheading", Kind: StoreFalse})
	sp.Add(&Action{Opts: []string{"-N", "--noreload"}, Dest: "noreload", Kind: StoreTrue})
	g := sp.MutexGroup(true)
	g.Add(&Action{Opts: []string{"-a", "--add"}, Dest: "action", Kind: StoreConst, Const: "add"})
	g.Add(&Action{Opts: []string{"-l", "--list"}, Dest: "action", Kind: StoreConst, Const: "list"})
	sp.Add(&Action{Opts: []string{"-t", "--type"}, Dest: "type"})
	sp.Add(&Action{Opts: []string{"-P", "--priority"}, Dest: "priority", Type: "int", Default: 400})
	sp.Add(&Action{Dest: "port", Nargs: Optional})
	return p
}

type result struct {
	ns     *Namespace
	code   int
	exited bool
	stderr string
}

func parse(args ...string) (r result) {
	var errbuf bytes.Buffer
	old := pyio.Stderr
	pyio.Stderr = &errbuf
	defer func() {
		pyio.Stderr = old
		r.stderr = errbuf.String()
		if e := recover(); e != nil {
			se, ok := e.(pyexc.SystemExit)
			if !ok {
				panic(e)
			}
			r.exited, r.code = true, se.Code
		}
	}()
	r.ns = testParser().ParseArgs(args)
	return r
}

func TestParse(t *testing.T) {
	tests := []struct {
		args []string
		want map[string]any
	}{
		{[]string{"port", "-a", "-t", "http_port_t", "80"},
			map[string]any{"action": "add", "type": "http_port_t", "port": "80", "noheading": true}},
		{[]string{"port", "-athttp_port_t", "80"},
			map[string]any{"action": "add", "type": "http_port_t", "port": "80"}},
		{[]string{"port", "--ty=http_port_t", "-lnC"},
			map[string]any{"action": "list", "type": "http_port_t", "noheading": false, "locallist": true}},
		{[]string{"port", "80", "-l", "-P", "7"},
			map[string]any{"action": "list", "port": "80", "priority": 7}},
		{[]string{"port", "-l", "--", "-5"},
			map[string]any{"action": "list", "port": "-5"}},
		{[]string{"port", "-l", "-5"},
			map[string]any{"action": "list", "port": "-5"}},
	}
	for _, tc := range tests {
		r := parse(tc.args...)
		if r.exited {
			t.Errorf("%v: exited with %d: %s", tc.args, r.code, r.stderr)
			continue
		}
		for k, v := range tc.want {
			if got := r.ns.Get(k); !reflect.DeepEqual(got, v) {
				t.Errorf("%v: %s = %#v, want %#v", tc.args, k, got, v)
			}
		}
	}
}

func TestNamespaceOrder(t *testing.T) {
	r := parse("port", "-l")
	want := []string{"subcommand", "locallist", "noheading", "noreload", "action", "type", "priority", "port"}
	if got := r.ns.Keys(); !reflect.DeepEqual(got, want) {
		t.Errorf("keys = %v, want %v", got, want)
	}
}

func TestErrors(t *testing.T) {
	tests := []struct {
		args []string
		msg  string
	}{
		{[]string{}, "prog: error: the following arguments are required: subcommand\n"},
		{[]string{"bogus"}, "prog: error: argument subcommand: invalid choice: 'bogus' (choose from 'port')\n"},
		{[]string{"port"}, "prog port: error: one of the arguments -a/--add -l/--list is required\n"},
		{[]string{"port", "-a", "-l"}, "prog port: error: argument -l/--list: not allowed with argument -a/--add\n"},
		{[]string{"port", "-l", "--no"}, "prog port: error: ambiguous option: --no could match --noheading, --noreload\n"},
		{[]string{"port", "-l", "-t"}, "prog port: error: argument -t/--type: expected one argument\n"},
		{[]string{"port", "-l", "-P", "x"}, "prog port: error: argument -P/--priority: invalid int value: 'x'\n"},
		{[]string{"port", "-l", "1", "2"}, "prog: error: unrecognized arguments: 2\n"},
		{[]string{"port", "-l", "-q"}, "prog: error: unrecognized arguments: -q\n"},
		{[]string{"port", "-l=x"}, "prog port: error: argument -l/--list: ignored explicit argument 'x'\n"},
	}
	for _, tc := range tests {
		r := parse(tc.args...)
		if !r.exited || r.code != 2 {
			t.Errorf("%v: exited=%v code=%d, want exit 2", tc.args, r.exited, r.code)
			continue
		}
		// the last line is the message, the rest is the usage
		lines := bytes.SplitAfter([]byte(r.stderr), []byte("\n"))
		got := string(lines[len(lines)-2])
		if got != tc.msg {
			t.Errorf("%v: message %q, want %q", tc.args, got, tc.msg)
		}
	}
}

func TestUsage(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	p := testParser()
	want := "usage: prog [-h] {port} ...\n"
	if got := p.FormatUsage(); got != want {
		t.Errorf("usage %q, want %q", got, want)
	}
	sp := p.sub.parsers["port"]
	want = "usage: prog port [-h] [-C] [-n] [-N] (-a | -l) [-t TYPE] [-P PRIORITY] [port]\n"
	if got := sp.FormatUsage(); got != want {
		t.Errorf("usage %q, want %q", got, want)
	}
}

func TestWrap(t *testing.T) {
	got := wrap("Select an alternate SELinux Policy Store to manage", 20)
	want := []string{"Select an alternate", "SELinux Policy Store", "to manage"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("wrap = %q, want %q", got, want)
	}
	got = wrap("with-out requiring modification", 12)
	want = []string{"with-out", "requiring", "modification"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("wrap = %q, want %q", got, want)
	}
}
