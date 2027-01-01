// SPDX-License-Identifier: GPL-2.0-or-later

// Package cli is a Go port of the python/semanage/semanage script: the
// argument parsers of all subcommands, the option conflict checks, the
// handlers and import/export.
package cli

import (
	"bufio"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"

	"github.com/SELinuxProject/selinux/go/internal/argparse"
	"github.com/SELinuxProject/selinux/go/internal/gettext"
	"github.com/SELinuxProject/selinux/go/internal/pyexc"
	"github.com/SELinuxProject/selinux/go/internal/pyio"
	"github.com/SELinuxProject/selinux/go/internal/seobject"
)

var T = gettext.T

// Argv is sys.argv; seParser.error() looks at its length.
var Argv []string

func print(s string) { pyio.Print(s) }

// ---------------------------------------------------------------------
// custom usages for selected main actions

type usageDict map[string][]string

func generateCustomUsage(text string, d usageDict) string {
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		text += k + " " + strings.Join(d[k], " ") + " |"
	}
	text = text[:len(text)-1] + "]"
	return T(text)
}

var (
	usageLogin     = "semanage login [-h] [-n] [-N] [-S STORE] ["
	usageLoginDict = usageDict{" --add": {"-s SEUSER", "-r RANGE", "LOGIN"}, " --modify": {"-s SEUSER", "-r RANGE", "LOGIN"}, " --delete": {"LOGIN"}, " --list": {"-C"}, " --extract": {""}, " --deleteall": {""}}

	usageFcontext     = "semanage fcontext [-h] [-n] [-N] [-S STORE] ["
	usageFcontextDict = usageDict{" --add": {"(", "-t TYPE", "-f FTYPE", "-r RANGE", "-s SEUSER", "|", "-e TARGET_PATH", ")", "FILE_SPEC"}, " --delete": {"(", "-t TYPE", "-f FTYPE", "|", "-e TARGET_PATH", ")", "FILE_SPEC"}, " --modify": {"(", "-t TYPE", "-f FTYPE", "-r RANGE", "-s SEUSER", "|", "-e TARGET_PATH", ")", "FILE_SPEC"}, " --list": {"[-C]"}, " --extract": {""}, " --deleteall": {""}}

	usageUser     = "semanage user [-h] [-n] [-N] [-S STORE] ["
	usageUserDict = usageDict{" --add": {"(", "-L LEVEL", "-R ROLES", "-r RANGE", "SEUSER", ")"}, " --delete": {"SEUSER"}, " --modify": {"(", "-L LEVEL", "-R ROLES", "-r RANGE", "-s SEUSER", "SEUSER", ")"}, " --list": {"-C"}, " --extract": {""}, " --deleteall": {""}}

	usagePort     = "semanage port [-h] [-n] [-N] [-S STORE] ["
	usagePortDict = usageDict{" --add": {"-t TYPE", "-p PROTOCOL", "-r RANGE", "(", "port_name", "|", "port_range", ")"}, " --modify": {"-t TYPE", "-p PROTOCOL", "-r RANGE", "(", "port_name", "|", "port_range", ")"}, " --delete": {"-p PROTOCOL", "(", "port_name", "|", "port_range", ")"}, " --list": {"-C"}, " --extract": {""}, " --deleteall": {""}}

	usageIbpkey     = "semanage ibpkey [-h] [-n] [-N] [-s STORE] ["
	usageIbpkeyDict = usageDict{" --add": {"-t TYPE", "-x SUBNET_PREFIX", "-r RANGE", "(", "ibpkey_name", "|", "pkey_range", ")"}, " --modify": {"-t TYPE", "-x SUBNET_PREFIX", "-r RANGE", "(", "ibpkey_name", "|", "pkey_range", ")"}, " --delete": {"-x SUBNET_PREFIX", "(", "ibpkey_name", "|", "pkey_range", ")"}, " --list": {"-C"}, " --extract": {""}, " --deleteall": {""}}

	usageIbendport     = "semanage ibendport [-h] [-n] [-N] [-s STORE] ["
	usageIbendportDict = usageDict{" --add": {"-t TYPE", "-z IBDEV_NAME", "-r RANGE", "(", "port", ")"}, " --modify": {"-t TYPE", "-z IBDEV_NAME", "-r RANGE", "(", "port", ")"}, " --delete": {"-z IBDEV_NAME", "-r RANGE", "(", "port", ")"}, " --list": {"-C"}, " --extract": {""}, " --deleteall": {""}}

	usageNode     = "semanage node [-h] [-n] [-N] [-S STORE] ["
	usageNodeDict = usageDict{" --add": {"-M NETMASK", "-p PROTOCOL", "-t TYPE", "-r RANGE", "node"}, " --modify": {"-M NETMASK", "-p PROTOCOL", "-t TYPE", "-r RANGE", "node"}, " --delete": {"-M NETMASK", "-p PROTOCOL", "node"}, " --list": {"-C"}, " --extract": {""}, " --deleteall": {""}}

	usageInterface     = "semanage interface [-h] [-n] [-N] [-S STORE] ["
	usageInterfaceDict = usageDict{" --add": {"-t TYPE", "-r RANGE", "interface"}, " --modify": {"-t TYPE", "-r RANGE", "interface"}, " --delete": {"interface"}, " --list": {"-C"}, " --extract": {""}, " --deleteall": {""}}

	usageBoolean     = "semanage boolean [-h] [-n] [-N] [-S STORE] ["
	usageBooleanDict = usageDict{" --modify": {"(", "--on", "|", "--off", ")", "boolean"}, " --list": {"-C"}, "  --extract": {""}, " --deleteall": {""}}
)

// seParserError is seParser.error().
func seParserError(p *argparse.Parser, msg string) {
	if len(Argv) == 2 {
		p.PrintHelp(pyio.Stdout)
	} else {
		p.PrintUsage(pyio.Stdout)
	}
	p.Exit(2, p.Prog+": error: "+msg+"\n")
}

// ---------------------------------------------------------------------
// handle_opts

// spec is an element of the {action: [conflict_opts, require_opts]}
// dictionaries. In the Python code some of these are tuples and some
// are plain strings (e.g. ('locallist') is just 'locallist'); for a
// string "in" means "is a substring of", and that behaviour is kept.
type spec struct {
	str   string
	tuple []string
	isStr bool
}

func s(v string) spec      { return spec{str: v, isStr: true} }
func tup(v ...string) spec { return spec{tuple: v} }
func (sp spec) has(k string) bool {
	if sp.isStr {
		return strings.Contains(sp.str, k)
	}
	for _, x := range sp.tuple {
		if x == k {
			return true
		}
	}
	return false
}

type optsDict map[string][2]spec

func handleOpts(args *argparse.Namespace, d optsDict, target string) {
	entry, ok := d[target]
	if !ok {
		return
	}
	for _, k := range args.Keys() {
		if entry[0].has(k) && args.Bool(k) {
			print(target + " option can not be used with --" + k)
			pyexc.Exit(2)
		}
	}
	for _, k := range args.Keys() {
		if entry[1].has(k) && !args.Bool(k) {
			print(k + " option is needed for " + target)
			pyexc.Exit(2)
		}
	}
}

func action(args *argparse.Namespace) string { return args.Str("action") }

// ---------------------------------------------------------------------
// shared options

func addStore(p *argparse.Parser) {
	p.Add(&argparse.Action{Opts: []string{"-S", "--store"}, Dest: "store", Default: argparse.Suppress, HelpText: T("Select an alternate SELinux Policy Store to manage")})
}

func addPriority(p *argparse.Parser) {
	p.Add(&argparse.Action{Opts: []string{"-P", "--priority"}, Dest: "priority", Type: "int", Default: 400, HelpText: T("Select a priority for module operations")})
}

func addNoheading(p *argparse.Parser, name string) {
	p.Add(&argparse.Action{Opts: []string{"-n", "--noheading"}, Dest: "noheading", Kind: argparse.StoreFalse, Default: true, HelpText: sprintfT("Do not print heading when listing %s object types", name)})
}

func addNoreload(p *argparse.Parser) {
	p.Add(&argparse.Action{Opts: []string{"-N", "--noreload"}, Dest: "noreload", Kind: argparse.StoreTrue, Default: false, HelpText: T("Do not reload policy after commit")})
}

func addLocallist(p *argparse.Parser, name string) {
	p.Add(&argparse.Action{Opts: []string{"-C", "--locallist"}, Dest: "locallist", Kind: argparse.StoreTrue, Default: false, HelpText: sprintfT("List %s local customizations", name)})
}

type adder interface {
	Add(a *argparse.Action) *argparse.Action
}

func constAction(g adder, short, long, cnst, help string) {
	g.Add(&argparse.Action{Opts: []string{short, long}, Dest: "action", Kind: argparse.StoreConst, Const: cnst, HelpText: help})
}

func addAdd(g adder, name string) {
	constAction(g, "-a", "--add", "add", sprintfT("Add a record of the %s object type", name))
}
func addModify(g adder, name string) {
	constAction(g, "-m", "--modify", "modify", sprintfT("Modify a record of the %s object type", name))
}
func addList(g adder, name string) {
	constAction(g, "-l", "--list", "list", sprintfT("List records of the %s object type", name))
}
func addDelete(g adder, name string) {
	constAction(g, "-d", "--delete", "delete", sprintfT("Delete a record of the %s object type", name))
}
func addExtract(g adder) {
	constAction(g, "-E", "--extract", "extract", T("Extract customizable commands, for use within a transaction"))
}
func addDeleteall(g adder, name string) {
	constAction(g, "-D", "--deleteall", "deleteall", sprintfT("Remove all %s objects local customizations", name))
}

func addType(p *argparse.Parser) {
	p.Add(&argparse.Action{Opts: []string{"-t", "--type"}, Dest: "type", HelpText: T("SELinux Type for the object")})
}

func addLevel(p *argparse.Parser) {
	p.Add(&argparse.Action{Opts: []string{"-L", "--level"}, Dest: "level", Default: "s0", HelpText: T("Default SELinux Level for SELinux user, s0 Default. (MLS/MCS Systems only)")})
}

func addRange(p *argparse.Parser) {
	p.Add(&argparse.Action{Opts: []string{"-r", "--range"}, Dest: "range", Default: "", HelpText: T("MLS/MCS Security Range (MLS/MCS Systems only) SELinux Range for SELinux login mapping defaults to the SELinux user record range. SELinux Range for SELinux user defaults to s0.")})
}

func addProto(p *argparse.Parser) {
	p.Add(&argparse.Action{Opts: []string{"-p", "--proto"}, Dest: "proto", HelpText: T("Protocol for the specified port (tcp|udp|dccp|sctp) or internet protocol version for the specified node (ipv4|ipv6).")})
}

func addSubnetPrefix(p *argparse.Parser) {
	p.Add(&argparse.Action{Opts: []string{"-x", "--subnet_prefix"}, Dest: "subnet_prefix", HelpText: T("Subnet prefix for  the specified infiniband ibpkey.")})
}

func addIbdevName(p *argparse.Parser) {
	p.Add(&argparse.Action{Opts: []string{"-z", "--ibdev_name"}, Dest: "ibdev_name", HelpText: T("Name for the specified infiniband end port.")})
}

func addSeuser(p *argparse.Parser) {
	p.Add(&argparse.Action{Opts: []string{"-s", "--seuser"}, Dest: "seuser", Default: "", HelpText: T("SELinux user name")})
}

func sprintfT(format, arg string) string {
	return strings.Replace(T(format), "%s", arg, 1)
}

func positional(p *argparse.Parser, dest, metavar, help string) {
	p.Add(&argparse.Action{Dest: dest, Nargs: argparse.Optional, Metavar: metavar, HelpText: help})
}

func setFunc(p *argparse.Parser, f func(*argparse.Namespace)) {
	p.SetDefault("func", f)
}

// ---------------------------------------------------------------------
// login

func handleLogin(args *argparse.Namespace) {
	loginArgs := optsDict{
		"list":      {tup("login", "seuser"), s("")},
		"add":       {s("locallist"), tup("seuser", "login")},
		"modify":    {s("locallist"), tup("login")},
		"delete":    {s("locallist"), tup("login")},
		"extract":   {tup("locallist", "login", "seuser"), s("")},
		"deleteall": {s("locallist"), s("")},
	}
	handleOpts(args, loginArgs, action(args))
	o := seobject.NewLoginRecords(args)
	switch action(args) {
	case "add":
		o.Add(args.Str("login"), args.Str("seuser"), args.Str("range"))
	case "modify":
		o.Modify(args.Str("login"), args.Str("seuser"), args.Str("range"))
	case "delete":
		o.Delete(args.Str("login"))
	case "list":
		o.List(args.Bool("noheading"), args.Bool("locallist"))
	case "deleteall":
		o.Deleteall()
	case "extract":
		for _, i := range o.Customized() {
			print("login " + i)
		}
	}
}

func setupLoginParser(sub *argparse.Subparsers) {
	p := sub.AddParser("login", generateCustomUsage(usageLogin, usageLoginDict), T("Manage login mappings between linux users and SELinux confined users"))
	addLocallist(p, "login")
	addNoheading(p, "login")
	addNoreload(p)
	addStore(p)
	addRange(p)
	g := p.MutexGroup(true)
	addAdd(g, "login")
	addDelete(g, "login")
	addModify(g, "login")
	addList(g, "login")
	addExtract(g)
	addDeleteall(g, "login")
	addSeuser(p)
	positional(p, "login", "", T("login_name | %%groupname"))
	setFunc(p, handleLogin)
}

// ---------------------------------------------------------------------
// fcontext

func handleFcontext(args *argparse.Namespace) {
	fcontextArgs := optsDict{
		"list":      {tup("equal", "ftype", "seuser", "type"), s("")},
		"add":       {s("locallist"), tup("type", "file_spec")},
		"modify":    {s("locallist"), tup("type", "file_spec")},
		"delete":    {s("locallist"), s("file_spec")},
		"extract":   {tup("locallist", "equal", "ftype", "seuser", "type"), s("")},
		"deleteall": {s("locallist"), s("")},
	}
	fcontextEqualArgs := optsDict{
		"equal": {tup("list", "locallist", "type", "ftype", "seuser", "deleteall", "extract"), s("file_spec")},
	}
	if args.Bool("action") && args.Bool("equal") {
		handleOpts(args, fcontextEqualArgs, "equal")
	} else {
		handleOpts(args, fcontextArgs, action(args))
	}
	o := seobject.NewFcontextRecords(args)
	equal := args.Str("equal")
	switch action(args) {
	case "add":
		if args.Bool("equal") {
			o.AddEqual(args.Str("file_spec"), equal)
		} else {
			o.Add(args.Str("file_spec"), args.Str("type"), args.Str("ftype"), args.Str("range"), args.Str("seuser"))
		}
	case "modify":
		if args.Bool("equal") {
			o.ModifyEqual(args.Str("file_spec"), equal)
		} else {
			o.Modify(args.Str("file_spec"), args.Str("type"), args.Str("ftype"), args.Str("range"), args.Str("seuser"))
		}
	case "delete":
		if args.Bool("equal") {
			o.Delete(args.Str("file_spec"), equal)
		} else {
			o.Delete(args.Str("file_spec"), args.Str("ftype"))
		}
	case "list":
		o.List(args.Bool("noheading"), args.Bool("locallist"))
	case "deleteall":
		o.Deleteall()
	case "extract":
		for _, i := range o.Customized() {
			print("fcontext " + i)
		}
	}
}

func setupFcontextParser(sub *argparse.Subparsers) {
	p := sub.AddParser("fcontext", generateCustomUsage(usageFcontext, usageFcontextDict), T("Manage file context mapping definitions"))
	addLocallist(p, "fcontext")
	addNoheading(p, "fcontext")
	addNoreload(p)
	addStore(p)
	g := p.MutexGroup(true)
	addAdd(g, "fcontext")
	addDelete(g, "fcontext")
	addModify(g, "fcontext")
	addList(g, "fcontext")
	addExtract(g)
	addDeleteall(g, "fcontext")
	p.Add(&argparse.Action{Opts: []string{"-e", "--equal"}, Dest: "equal", Metavar: "TARGET_PATH", HelpText: T("Substitute FILE_SPEC with TARGET_PATH for file label lookup. This is used with fcontext. Requires source and target path arguments to be path prefixes and does not support regular expressions. The context labeling for the target subtree is made equivalent to that defined for the source.")})
	p.Add(&argparse.Action{Opts: []string{"-f", "--ftype"}, Dest: "ftype", Default: "", Choices: []string{"a", "f", "d", "c", "b", "s", "l", "p"}, HelpText: T(`File Type. This is used with fcontext. Requires a file type as shown in the mode field by ls, e.g. use d to match only directories or f to match only regular files. The following file type options can be passed: f (regular file), d (directory), c (character device), b (block device), s (socket), l (symbolic link), p (named pipe). If you do not specify a file type, the file type will default to "all files".`)})
	addSeuser(p)
	addType(p)
	addRange(p)
	positional(p, "file_spec", "FILE_SPEC", T("Path to be labeled (may be in the form of a Perl compatible regular expression)"))
	setFunc(p, handleFcontext)
}

// ---------------------------------------------------------------------
// user

func handleUser(args *argparse.Namespace) {
	userArgs := optsDict{
		"list":      {tup("selinux_name", "seuser", "roles"), s("")},
		"add":       {s("locallist"), tup("roles", "selinux_name")},
		"modify":    {s("locallist"), tup("selinux_name")},
		"delete":    {s("locallist"), tup("selinux_name")},
		"extract":   {tup("locallist", "selinux_name", "seuser", "role"), s("")},
		"deleteall": {s("locallist"), s("")},
	}
	handleOpts(args, userArgs, action(args))
	o := seobject.NewSeluserRecords(args)
	roles, _ := args.Get("roles").([]string)
	switch action(args) {
	case "add":
		o.Add(args.Str("selinux_name"), roles, args.Str("level"), args.Str("range"), args.Str("prefix"))
	case "modify":
		o.Modify(args.Str("selinux_name"), roles, args.Str("level"), args.Str("range"), args.Str("prefix"))
	case "delete":
		o.Delete(args.Str("selinux_name"))
	case "list":
		o.List(args.Bool("noheading"), args.Bool("locallist"))
	case "deleteall":
		o.Deleteall()
	case "extract":
		for _, i := range o.Customized() {
			print("user " + i)
		}
	}
}

// checkRole is the CheckRole argparse action.
func checkRole(p *argparse.Parser, ns *argparse.Namespace, value any, opt string) error {
	newval, _ := ns.Get("roles").([]string)
	newval = append([]string{}, newval...)
	roles := seobject.AllRoles()
	for _, v := range strings.Fields(value.(string)) {
		found := false
		for _, r := range roles {
			if r == v {
				found = true
			}
		}
		if !found {
			pyexc.ValueError("%s must be an SELinux role:\nValid roles: %s", v, strings.Join(roles, ", "))
		}
		newval = append(newval, v)
	}
	ns.Set("roles", newval)
	return nil
}

func setupUserParser(sub *argparse.Subparsers) {
	p := sub.AddParser("user", generateCustomUsage(usageUser, usageUserDict), T("Manage SELinux confined users (Roles and levels for an SELinux user)"))
	addLocallist(p, "user")
	addNoheading(p, "user")
	addNoreload(p)
	addStore(p)
	g := p.MutexGroup(true)
	addAdd(g, "user")
	addDelete(g, "user")
	addModify(g, "user")
	addList(g, "user")
	addExtract(g)
	addDeleteall(g, "user")
	addLevel(p)
	addRange(p)
	p.Add(&argparse.Action{Opts: []string{"-R", "--roles"}, Dest: "roles", Kind: argparse.Custom, Default: []string{}, Call: checkRole,
		HelpText: T("SELinux Roles. You must enclose multiple roles within quotes, separate by spaces. Or specify -R multiple times.")})
	p.Add(&argparse.Action{Opts: []string{"-P", "--prefix"}, Dest: "prefix", Default: "user",
		HelpText: T("Labeling prefix for the SELinux user, used by genhomedircon when generating home directory labels. Defaults to 'user'.")})
	positional(p, "selinux_name", "", T("selinux_name"))
	setFunc(p, handleUser)
}

// ---------------------------------------------------------------------
// port, ibpkey, ibendport

func handlePort(args *argparse.Namespace) {
	portArgs := optsDict{
		"list":      {tup("port", "type", "proto"), s("")},
		"add":       {s("locallist"), tup("type", "port", "proto")},
		"modify":    {s("localist"), tup("port", "proto")},
		"delete":    {s("locallist"), tup("port", "proto")},
		"extract":   {tup("locallist", "port", "type", "proto"), s("")},
		"deleteall": {s("locallist"), s("")},
	}
	handleOpts(args, portArgs, action(args))
	o := seobject.NewPortRecords(args)
	switch action(args) {
	case "add":
		o.Add(args.Str("port"), args.Str("proto"), args.Str("range"), args.Str("type"))
	case "modify":
		o.Modify(args.Str("port"), args.Str("proto"), args.Str("range"), args.Str("type"))
	case "delete":
		o.Delete(args.Str("port"), args.Str("proto"))
	case "list":
		o.List(args.Bool("noheading"), args.Bool("locallist"))
	case "deleteall":
		o.Deleteall()
	case "extract":
		for _, i := range o.Customized() {
			print("port " + i)
		}
	}
}

func setupPortParser(sub *argparse.Subparsers) {
	p := sub.AddParser("port", generateCustomUsage(usagePort, usagePortDict), T("Manage network port type definitions"))
	addLocallist(p, "port")
	addNoheading(p, "port")
	addNoreload(p)
	addStore(p)
	g := p.MutexGroup(true)
	addAdd(g, "port")
	addDelete(g, "port")
	addModify(g, "port")
	addList(g, "port")
	addExtract(g)
	addDeleteall(g, "port")
	addType(p)
	addRange(p)
	addProto(p)
	positional(p, "port", "", T("port | port_range"))
	setFunc(p, handlePort)
}

func handlePkey(args *argparse.Namespace) {
	ibpkeyArgs := optsDict{
		"list":      {tup("ibpkey", "type", "subnet_prefix"), s("")},
		"add":       {s("locallist"), tup("type", "ibpkey", "subnet_prefix")},
		"modify":    {s("localist"), tup("ibpkey", "subnet_prefix")},
		"delete":    {s("locallist"), tup("ibpkey", "subnet_prefix")},
		"extract":   {tup("locallist", "ibpkey", "type", "subnet prefix"), s("")},
		"deleteall": {s("locallist"), s("")},
	}
	handleOpts(args, ibpkeyArgs, action(args))
	o := seobject.NewIbpkeyRecords(args)
	switch action(args) {
	case "add":
		o.Add(args.Str("ibpkey"), args.Str("subnet_prefix"), args.Str("range"), args.Str("type"))
	case "modify":
		o.Modify(args.Str("ibpkey"), args.Str("subnet_prefix"), args.Str("range"), args.Str("type"))
	case "delete":
		o.Delete(args.Str("ibpkey"), args.Str("subnet_prefix"))
	case "list":
		o.List(args.Bool("noheading"), args.Bool("locallist"))
	case "deleteall":
		o.Deleteall()
	case "extract":
		for _, i := range o.Customized() {
			print("ibpkey " + i)
		}
	}
}

func setupPkeyParser(sub *argparse.Subparsers) {
	p := sub.AddParser("ibpkey", generateCustomUsage(usageIbpkey, usageIbpkeyDict), T("Manage infiniband ibpkey type definitions"))
	addLocallist(p, "ibpkey")
	addNoheading(p, "ibpkey")
	addNoreload(p)
	addStore(p)
	g := p.MutexGroup(true)
	addAdd(g, "ibpkey")
	addDelete(g, "ibpkey")
	addModify(g, "ibpkey")
	addList(g, "ibpkey")
	addExtract(g)
	addDeleteall(g, "ibpkey")
	addType(p)
	addRange(p)
	addSubnetPrefix(p)
	positional(p, "ibpkey", "", T("pkey | pkey_range"))
	setFunc(p, handlePkey)
}

func handleIbendport(args *argparse.Namespace) {
	ibendportArgs := optsDict{
		"list":      {tup("ibendport", "type", "ibdev_name"), s("")},
		"add":       {s("locallist"), tup("type", "ibendport", "ibdev_name")},
		"modify":    {s("localist"), tup("ibendport", "ibdev_name")},
		"delete":    {s("locallist"), tup("ibendport", "ibdev_name")},
		"extract":   {tup("locallist", "ibendport", "type", "ibdev_name"), s("")},
		"deleteall": {s("locallist"), s("")},
	}
	handleOpts(args, ibendportArgs, action(args))
	o := seobject.NewIbendportRecords(args)
	switch action(args) {
	case "add":
		o.Add(args.Str("ibendport"), args.Str("ibdev_name"), args.Str("range"), args.Str("type"))
	case "modify":
		o.Modify(args.Str("ibendport"), args.Str("ibdev_name"), args.Str("range"), args.Str("type"))
	case "delete":
		o.Delete(args.Str("ibendport"), args.Str("ibdev_name"))
	case "list":
		o.List(args.Bool("noheading"), args.Bool("locallist"))
	case "deleteall":
		o.Deleteall()
	case "extract":
		for _, i := range o.Customized() {
			print("ibendport " + i)
		}
	}
}

func setupIbendportParser(sub *argparse.Subparsers) {
	p := sub.AddParser("ibendport", generateCustomUsage(usageIbendport, usageIbendportDict), T("Manage infiniband end port type definitions"))
	addLocallist(p, "ibendport")
	addNoheading(p, "ibendport")
	addNoreload(p)
	addStore(p)
	g := p.MutexGroup(true)
	addAdd(g, "ibendport")
	addDelete(g, "ibendport")
	addModify(g, "ibendport")
	addList(g, "ibendport")
	addExtract(g)
	addDeleteall(g, "ibendport")
	addType(p)
	addRange(p)
	addIbdevName(p)
	positional(p, "ibendport", "", T("ibendport"))
	setFunc(p, handleIbendport)
}

// ---------------------------------------------------------------------
// interface, node

func handleInterface(args *argparse.Namespace) {
	interfaceArgs := optsDict{
		"list":      {s("interface"), s("")},
		"add":       {s("locallist"), tup("type", "interface")},
		"modify":    {s("locallist"), tup("type", "interface")},
		"delete":    {s("locallist"), s("interface")},
		"extract":   {tup("locallist", "interface", "type"), s("")},
		"deleteall": {s("locallist"), s("")},
	}
	handleOpts(args, interfaceArgs, action(args))
	o := seobject.NewInterfaceRecords(args)
	switch action(args) {
	case "add":
		o.Add(args.Str("interface"), args.Str("range"), args.Str("type"))
	case "modify":
		o.Modify(args.Str("interface"), args.Str("range"), args.Str("type"))
	case "delete":
		o.Delete(args.Str("interface"))
	case "list":
		o.List(args.Bool("noheading"), args.Bool("locallist"))
	case "deleteall":
		o.Deleteall()
	case "extract":
		for _, i := range o.Customized() {
			print("interface " + i)
		}
	}
}

func setupInterfaceParser(sub *argparse.Subparsers) {
	p := sub.AddParser("interface", generateCustomUsage(usageInterface, usageInterfaceDict), T("Manage network interface type definitions"))
	addLocallist(p, "interface")
	addNoheading(p, "interface")
	addNoreload(p)
	addStore(p)
	addType(p)
	addRange(p)
	g := p.MutexGroup(true)
	addAdd(g, "interface")
	addDelete(g, "interface")
	addModify(g, "interface")
	addList(g, "interface")
	addExtract(g)
	addDeleteall(g, "interface")
	positional(p, "interface", "", T("interface_spec"))
	setFunc(p, handleInterface)
}

func handleNode(args *argparse.Namespace) {
	nodeArgs := optsDict{
		"list":      {tup("node", "type", "proto", "netmask"), s("")},
		"add":       {s("locallist"), tup("type", "node", "proto", "netmask")},
		"modify":    {s("locallist"), tup("node", "netmask", "proto")},
		"delete":    {s("locallist"), tup("node", "netmask", "prototype")},
		"extract":   {tup("locallist", "node", "type", "proto", "netmask"), s("")},
		"deleteall": {s("locallist"), s("")},
	}
	handleOpts(args, nodeArgs, action(args))
	o := seobject.NewNodeRecords(args)
	switch action(args) {
	case "add":
		o.Add(args.Str("node"), args.Str("netmask"), args.Str("proto"), args.Str("range"), args.Str("type"))
	case "modify":
		o.Modify(args.Str("node"), args.Str("netmask"), args.Str("proto"), args.Str("range"), args.Str("type"))
	case "delete":
		o.Delete(args.Str("node"), args.Str("netmask"), args.Str("proto"))
	case "list":
		o.List(args.Bool("noheading"), args.Bool("locallist"))
	case "deleteall":
		o.Deleteall()
	case "extract":
		for _, i := range o.Customized() {
			print("node " + i)
		}
	}
}

func setupNodeParser(sub *argparse.Subparsers) {
	p := sub.AddParser("node", generateCustomUsage(usageNode, usageNodeDict), T("Manage network node type definitions"))
	addLocallist(p, "node")
	addNoheading(p, "node")
	addNoreload(p)
	addStore(p)
	g := p.MutexGroup(true)
	addAdd(g, "node")
	addDelete(g, "node")
	addModify(g, "node")
	addList(g, "node")
	addExtract(g)
	addDeleteall(g, "node")
	p.Add(&argparse.Action{Opts: []string{"-M", "--netmask"}, Dest: "netmask", HelpText: T("Network Mask")})
	addType(p)
	addRange(p)
	addProto(p)
	positional(p, "node", "", T("node"))
	setFunc(p, handleNode)
}

// ---------------------------------------------------------------------
// module

func handleModule(args *argparse.Namespace) {
	o := seobject.NewModuleRecords(args)
	priority, _ := args.Get("priority").(int)
	if v, ok := args.Get("action_add").([]string); ok && len(v) > 0 {
		o.Add(v[0], priority)
	}
	if v, ok := args.Get("action_enable").([]string); ok && len(v) > 0 {
		o.SetEnabled(strings.Join(v, " "), true)
	}
	if v, ok := args.Get("action_disable").([]string); ok && len(v) > 0 {
		o.SetEnabled(strings.Join(v, " "), false)
	}
	if v, ok := args.Get("action_remove").([]string); ok && len(v) > 0 {
		o.Delete(strings.Join(v, " "), priority)
	}
	switch action(args) {
	case "deleteall":
		o.Deleteall()
	case "list":
		o.List(args.Bool("noheading"), args.Bool("locallist"))
	case "extract":
		for _, i := range o.Customized() {
			print("module " + i)
		}
	}
}

func setupModuleParser(sub *argparse.Subparsers) {
	p := sub.AddParser("module", "", T("Manage SELinux policy modules"))
	addNoheading(p, "module")
	addNoreload(p)
	addStore(p)
	addLocallist(p, "module")
	addPriority(p)
	g := p.MutexGroup(true)
	addList(g, "module")
	addExtract(g)
	addDeleteall(g, "module")
	g.Add(&argparse.Action{Opts: []string{"-a", "--add"}, Dest: "action_add", Nargs: "1", Metavar: "module_name", HelpText: T("Add a module")})
	g.Add(&argparse.Action{Opts: []string{"-r", "--remove"}, Dest: "action_remove", Nargs: argparse.OneOrMore, Metavar: "module_name", HelpText: T("Remove a module")})
	g.Add(&argparse.Action{Opts: []string{"-d", "--disable"}, Dest: "action_disable", Nargs: argparse.OneOrMore, Metavar: "module_name", HelpText: T("Disable a module")})
	g.Add(&argparse.Action{Opts: []string{"-e", "--enable"}, Dest: "action_enable", Nargs: argparse.OneOrMore, Metavar: "module_name", HelpText: T("Enable a module")})
	setFunc(p, handleModule)
}

// ---------------------------------------------------------------------
// boolean

func handleBoolean(args *argparse.Namespace) {
	booleanArgs := optsDict{
		"list":      {tup("state", "boolean"), s("")},
		"modify":    {s("localist"), tup("boolean", "state")},
		"extract":   {tup("locallist", "state", "boolean"), s("")},
		"deleteall": {s("locallist"), s("")},
		"state":     {tup("locallist", "list", "extract", "deleteall"), s("modify")},
	}
	handleOpts(args, booleanArgs, action(args))
	o := seobject.NewBooleanRecords(args)
	switch action(args) {
	case "modify":
		if args.Bool("boolean") {
			o.Modify(args.Str("boolean"), args.Str("state"))
		}
	case "list":
		o.List(args.Bool("noheading"), args.Bool("locallist"))
	case "deleteall":
		o.Deleteall()
	case "extract":
		for _, i := range o.Customized() {
			print("boolean " + i)
		}
	}
}

func setupBooleanParser(sub *argparse.Subparsers) {
	p := sub.AddParser("boolean", generateCustomUsage(usageBoolean, usageBooleanDict), T("Manage booleans to selectively enable functionality"))
	addLocallist(p, "boolean")
	addNoheading(p, "boolean")
	addNoreload(p)
	addStore(p)
	positional(p, "boolean", "", T("boolean"))
	g := p.MutexGroup(true)
	addModify(g, "boolean")
	addList(g, "boolean")
	addExtract(g)
	addDeleteall(g, "boolean")
	bg := p.MutexGroup(false)
	bg.Add(&argparse.Action{Opts: []string{"-1", "--on"}, Dest: "state", Kind: argparse.StoreConst, Const: "on", HelpText: T("Enable the boolean")})
	bg.Add(&argparse.Action{Opts: []string{"-0", "--off"}, Dest: "state", Kind: argparse.StoreConst, Const: "off", HelpText: T("Disable the boolean")})
	setFunc(p, handleBoolean)
}

// ---------------------------------------------------------------------
// permissive, dontaudit

func handlePermissive(args *argparse.Namespace) {
	o := seobject.NewPermissiveRecords(args)
	switch {
	case action(args) == "list":
		o.List(args.Bool("noheading"))
	case action(args) == "deleteall":
		o.Deleteall()
	case action(args) == "extract":
		for _, i := range o.Customized() {
			print("permissive " + i)
		}
	case args.Get("type") != nil:
		if action(args) == "add" {
			o.Add(args.Str("type"))
		}
		if action(args) == "delete" {
			o.Delete(args.Str("type"))
		}
	default:
		args.Get("parser").(*argparse.Parser).Error(T("semanage permissive: error: the following argument is required: type\n"))
	}
}

func setupPermissiveParser(sub *argparse.Subparsers) {
	p := sub.AddParser("permissive", "", T("Manage process type enforcement mode"))
	g := p.MutexGroup(true)
	addAdd(g, "permissive")
	addDelete(g, "permissive")
	addDeleteall(g, "permissive")
	addExtract(g)
	addList(g, "permissive")
	addNoheading(p, "permissive")
	addNoreload(p)
	addStore(p)
	positional(p, "type", "", T("type"))
	setFunc(p, handlePermissive)
	p.SetDefault("parser", p)
}

func handleDontaudit(args *argparse.Namespace) {
	seobject.NewDontaudit(args).Toggle(args.Str("action"))
}

func setupDontauditParser(sub *argparse.Subparsers) {
	p := sub.AddParser("dontaudit", "", T("Disable/Enable dontaudit rules in policy"))
	addNoreload(p)
	addStore(p)
	p.Add(&argparse.Action{Dest: "action", Choices: []string{"on", "off"}})
	setFunc(p, handleDontaudit)
}

// ---------------------------------------------------------------------
// export, import

var manageditems = []string{"boolean", "login", "interface", "user", "port", "node", "fcontext", "module", "ibendport", "ibpkey", "permissive"}

func newObject(name string, args *argparse.Namespace) seobject.Object {
	switch name {
	case "login":
		return seobject.NewLoginRecords(args)
	case "user":
		return seobject.NewSeluserRecords(args)
	case "port":
		return seobject.NewPortRecords(args)
	case "module":
		return seobject.NewModuleRecords(args)
	case "interface":
		return seobject.NewInterfaceRecords(args)
	case "node":
		return seobject.NewNodeRecords(args)
	case "fcontext":
		return seobject.NewFcontextRecords(args)
	case "boolean":
		return seobject.NewBooleanRecords(args)
	case "permissive":
		return seobject.NewPermissiveRecords(args)
	case "ibpkey":
		return seobject.NewIbpkeyRecords(args)
	case "ibendport":
		return seobject.NewIbendportRecords(args)
	}
	return nil
}

func handleExport(args *argparse.Namespace) {
	for _, i := range manageditems {
		print(i + " -D")
	}
	for _, i := range manageditems {
		o := newObject(i, args)
		for _, c := range o.Customized() {
			print(i + " " + c)
		}
	}
	pyexc.Exit(0)
}

func setExportFile(p *argparse.Parser, ns *argparse.Namespace, value any, opt string) error {
	v, _ := value.(string)
	if v != "" && v != "-" {
		f, err := os.OpenFile(v, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
		if err != nil {
			e := pyexc.FromOSError(err)
			io.WriteString(pyio.Stderr, "Traceback (most recent call last):\n"+e.Class+": "+e.Str+"\n")
			pyexc.Exit(1)
		}
		pyio.RedirectStdout(f)
	}
	ns.Set("output_file", value)
	return nil
}

func setupExportParser(sub *argparse.Subparsers) {
	p := sub.AddParser("export", "", T("Output local customizations"))
	addStore(p)
	p.Add(&argparse.Action{Opts: []string{"-f", "--output_file"}, Dest: "output_file", Kind: argparse.Custom, Call: setExportFile, HelpText: T("Output file")})
	setFunc(p, handleExport)
}

// stdin is the current standard input; "import -f FILE" replaces it.
var stdin io.Reader = os.Stdin

func setImportFile(p *argparse.Parser, ns *argparse.Namespace, value any, opt string) error {
	v, _ := value.(string)
	if v != "" && v != "-" {
		f, err := os.Open(v)
		if err == nil {
			// Go's os.Open() succeeds on a directory, Python's open()
			// raises IsADirectoryError.
			if st, serr := f.Stat(); serr == nil && st.IsDir() {
				f.Close()
				err = &os.PathError{Op: "read", Path: v, Err: syscall.EISDIR}
			}
		}
		if err != nil {
			e := pyexc.FromOSError(err)
			io.WriteString(pyio.Stderr, e.Class+": "+e.Str+"\n")
			pyexc.Exit(1)
		}
		stdin = f
	}
	ns.Set("input_file", value)
	return nil
}

// mkargv splits an import record like the Python mkargv().
func mkargv(line string) []string {
	l := strings.Fields(line)
	var ret []string
	i := 0
	for i < len(l) {
		for _, q := range []struct{ ch string }{{`"`}, {`'`}} {
			// len(re.findall(quote, l[i])) in the Python code
			cnt := strings.Count(l[i], q.ch)
			if cnt > 1 {
				ret = append(ret, strings.Trim(l[i], q.ch))
				i++
				goto next
			}
			if cnt == 1 {
				quote := []string{strings.Trim(l[i], q.ch)}
				i++
				for i < len(l) && !strings.Contains(l[i], q.ch) {
					quote = append(quote, l[i])
					i++
				}
				if i == len(l) {
					pyexc.ValueError(T("Unterminated quote in import data: %s"), line)
				}
				quote = append(quote, strings.Trim(l[i], q.ch))
				ret = append(ret, strings.Join(quote, " "))
				i++
				goto next
			}
		}
		ret = append(ret, l[i])
		i++
	next:
	}
	return ret
}

func readLines(r io.Reader) []string {
	br := bufio.NewReader(r)
	var lines []string
	for {
		line, err := br.ReadString('\n')
		if line != "" {
			lines = append(lines, line)
		}
		if err != nil {
			if err != io.EOF {
				pyexc.RaiseOSError(err)
			}
			break
		}
	}
	return lines
}

func handleImport(args *argparse.Namespace) {
	trans := seobject.NewRecords(args)
	trans.Start()
	var deleteCommands, commands []string
	for _, l := range readLines(stdin) {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if strings.Contains(l, "-d") || strings.Contains(l, "-D") {
			deleteCommands = append(deleteCommands, l)
		} else {
			commands = append(commands, l)
		}
	}
	if len(deleteCommands) > 0 {
		importHelper(deleteCommands)
		trans.Finish()
		trans.Start()
	}
	importHelper(commands)
	trans.Finish()
}

func importHelper(commands []string) {
	for _, l := range commands {
		func() {
			defer func() {
				if r := recover(); r != nil {
					if e, ok := r.(*pyexc.Exception); ok && (e.Class == "ValueError" || e.OSError) {
						io.WriteString(pyio.Stderr, e.Class+": "+e.Str+"\n")
						pyexc.Exit(1)
					}
					panic(r)
				}
			}()
			p := CreateCommandParser(true)
			args := p.ParseArgs(mkargv(l))
			if args.Has("store") {
				p.Error(T("Select the policy store on the import command, not in an import record"))
			}
			args.Get("func").(func(*argparse.Namespace))(args)
		}()
	}
}

func setupImportParser(sub *argparse.Subparsers) {
	p := sub.AddParser("import", "", T("Import local customizations"))
	addNoreload(p)
	addStore(p)
	p.Add(&argparse.Action{Opts: []string{"-f", "--input_file"}, Dest: "input_file", Kind: argparse.Custom, Call: setImportFile, HelpText: T("Input file")})
	setFunc(p, handleImport)
}

// ---------------------------------------------------------------------

// CreateCommandParser builds the semanage argument parser.
func CreateCommandParser(importing bool) *argparse.Parser {
	p := argparse.New("semanage", "", T("semanage is used to configure certain elements of SELinux policy with-out requiring modification or recompilation from policy source."))
	p.ErrorFunc = seParserError
	sub := p.AddSubparsers("subcommand", true)
	// The lines of an import are customization records only.
	if !importing {
		setupImportParser(sub)
		setupExportParser(sub)
	}
	setupLoginParser(sub)
	setupUserParser(sub)
	setupPortParser(sub)
	setupPkeyParser(sub)
	setupIbendportParser(sub)
	setupInterfaceParser(sub)
	setupModuleParser(sub)
	setupNodeParser(sub)
	setupFcontextParser(sub)
	setupBooleanParser(sub)
	setupPermissiveParser(sub)
	setupDontauditParser(sub)
	return p
}

func makeIOArgs(args []string) []string {
	origin := map[string]bool{"-S": true, "-o": true, "-i": true, "targeted": true, "minimum": true, "mls": true}
	var argsFile, argsIE, argsSub []string
	for _, i := range args {
		switch {
		case i == "-o":
			argsSub = []string{"export"}
		case i == "-i":
			argsSub = []string{"import"}
		case !origin[i]:
			argsFile = []string{"-f", i}
		default:
			argsIE = append(argsIE, i)
		}
	}
	return append(append(argsSub, argsIE...), argsFile...)
}

// MakeArgs is make_args(): it maps the old "-o"/"-i" forms to export
// and import.
func MakeArgs(argv []string) []string {
	if len(argv) == 0 {
		return nil
	}
	for _, a := range argv[1:] {
		if a == "-o" || a == "-i" {
			return makeIOArgs(argv[1:])
		}
	}
	return argv[1:]
}

// Run parses the command line and runs the selected handler.
func Run(argv []string) {
	Argv = argv
	p := CreateCommandParser(false)
	args := p.ParseArgs(MakeArgs(argv))
	args.Get("func").(func(*argparse.Namespace))(args)
	pyexc.Exit(0)
}
