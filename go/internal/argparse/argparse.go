// SPDX-License-Identifier: GPL-2.0-or-later

// Package argparse reimplements the subset of Python's argparse module
// (as of CPython 3.13) that the semanage command line uses, with the
// same parsing rules, error messages and help layout. Keeping the
// parsing rules identical is part of semanage's compatibility contract:
// abbreviated long options, grouped short options, option values glued
// to the option, mutually exclusive groups and the exit status 2 on
// errors all behave as in the Python tool.
package argparse

import (
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/SELinuxProject/selinux/go/internal/pyexc"
	"github.com/SELinuxProject/selinux/go/internal/pyfmt"
	"github.com/SELinuxProject/selinux/go/internal/pyio"
)

// Kind is the argparse action class.
type Kind int

const (
	Store Kind = iota
	StoreConst
	StoreTrue
	StoreFalse
	Help
	SubparsersKind
	Custom
	choicesPseudo
)

// Special nargs values.
const (
	NargsNone  = ""
	Optional   = "?"
	ZeroOrMore = "*"
	OneOrMore  = "+"
	ParserN    = "A..."
)

type suppressT struct{}

// Suppress is argparse.SUPPRESS.
var Suppress any = suppressT{}

// Action is an argparse action.
type Action struct {
	Opts     []string
	Dest     string
	Kind     Kind
	Nargs    string
	Const    any
	Default  any
	Choices  []string
	Type     string // "" (str) or "int"
	Metavar  string
	HelpText string
	Required bool
	// Call implements a Custom action. It may raise pyexc exceptions or
	// return an *ArgumentError.
	Call func(p *Parser, ns *Namespace, value any, opt string) error

	sub *Subparsers
}

func (a *Action) nargsInt() (int, bool) {
	n, err := strconv.Atoi(a.Nargs)
	return n, err == nil
}

// ArgumentError is argparse.ArgumentError.
type ArgumentError struct {
	Action *Action
	Msg    string
}

func (e *ArgumentError) Error() string {
	if e.Action != nil {
		if name := actionName(e.Action); name != "" {
			return fmt.Sprintf("argument %s: %s", name, e.Msg)
		}
	}
	return e.Msg
}

func actionName(a *Action) string {
	switch {
	case a == nil:
		return ""
	case len(a.Opts) > 0:
		return strings.Join(a.Opts, "/")
	case a.Metavar != "":
		return a.Metavar
	case a.Dest != "":
		return a.Dest
	case a.Choices != nil:
		return "{" + strings.Join(a.Choices, ",") + "}"
	}
	return ""
}

// Namespace is an argparse.Namespace; it keeps the insertion order of
// the attributes, which semanage depends on (handle_opts() iterates over
// vars(args)).
type Namespace struct {
	keys []string
	vals map[string]any
}

// NewNamespace returns an empty namespace.
func NewNamespace() *Namespace {
	return &Namespace{vals: map[string]any{}}
}

// Set sets an attribute.
func (n *Namespace) Set(k string, v any) {
	if _, ok := n.vals[k]; !ok {
		n.keys = append(n.keys, k)
	}
	n.vals[k] = v
}

// Has tells whether an attribute exists.
func (n *Namespace) Has(k string) bool {
	_, ok := n.vals[k]
	return ok
}

// Get returns an attribute (nil if it does not exist).
func (n *Namespace) Get(k string) any { return n.vals[k] }

// Str returns a string attribute; None (also for a missing attribute)
// is returned as pyfmt.None.
func (n *Namespace) Str(k string) string {
	if s, ok := n.vals[k].(string); ok {
		return s
	}
	return pyfmt.None
}

// Bool returns a boolean attribute.
func (n *Namespace) Bool(k string) bool { return pyfmt.Truthy(n.vals[k]) }

// Del removes an attribute.
func (n *Namespace) Del(k string) {
	if _, ok := n.vals[k]; !ok {
		return
	}
	delete(n.vals, k)
	for i, key := range n.keys {
		if key == k {
			n.keys = append(n.keys[:i], n.keys[i+1:]...)
			break
		}
	}
}

// Keys returns the attribute names in insertion order.
func (n *Namespace) Keys() []string { return append([]string(nil), n.keys...) }

const unrecognizedAttr = "_unrecognized_args"

// Group is a mutually exclusive group.
type Group struct {
	parser   *Parser
	actions  []*Action
	Required bool
}

// Add adds an action to the group (and to the parser).
func (g *Group) Add(a *Action) *Action {
	g.parser.Add(a)
	g.actions = append(g.actions, a)
	return a
}

// Subparsers is the action returned by add_subparsers().
type Subparsers struct {
	action  *Action
	parent  *Parser
	names   []string
	parsers map[string]*Parser
	pseudo  []*Action
}

// Parser is an ArgumentParser.
type Parser struct {
	Prog        string
	Usage       string
	Description string
	// ErrorFunc replaces ArgumentParser.error() (semanage's seParser).
	ErrorFunc func(p *Parser, msg string)

	actions     []*Action
	optMap      map[string]*Action
	optOrder    []string
	groups      []*Group
	defaultKeys []string
	defaults    map[string]any
	hasNegOpts  bool
	sub         *Subparsers
}

var negNumber = regexp.MustCompile(`^-\d+$|^-\d*\.\d+$`)

// New creates a parser with the -h/--help option.
func New(prog, usage, description string) *Parser {
	p := &Parser{Prog: prog, Usage: usage, Description: description,
		optMap: map[string]*Action{}, defaults: map[string]any{}}
	p.Add(&Action{Opts: []string{"-h", "--help"}, Dest: "help", Kind: Help,
		Default: Suppress, HelpText: "show this help message and exit"})
	return p
}

// Add adds an action (add_argument()).
func (p *Parser) Add(a *Action) *Action {
	switch a.Kind {
	case StoreTrue:
		a.Nargs, a.Const = "0", true
		if a.Default == nil {
			a.Default = false
		}
	case StoreFalse:
		a.Nargs, a.Const = "0", false
		if a.Default == nil {
			a.Default = true
		}
	case StoreConst, Help:
		a.Nargs = "0"
	}
	if a.Kind == Help {
		a.Dest = ""
	}
	if len(a.Opts) == 0 && a.Kind != SubparsersKind {
		a.Required = a.Nargs != Optional && a.Nargs != ZeroOrMore
	}
	p.actions = append(p.actions, a)
	for _, o := range a.Opts {
		p.optMap[o] = a
		p.optOrder = append(p.optOrder, o)
		if negNumber.MatchString(o) {
			p.hasNegOpts = true
		}
	}
	return a
}

// MutexGroup creates a mutually exclusive group.
func (p *Parser) MutexGroup(required bool) *Group {
	g := &Group{parser: p, Required: required}
	p.groups = append(p.groups, g)
	return g
}

// SetDefault is set_defaults().
func (p *Parser) SetDefault(k string, v any) {
	if _, ok := p.defaults[k]; !ok {
		p.defaultKeys = append(p.defaultKeys, k)
	}
	p.defaults[k] = v
}

// AddSubparsers is add_subparsers(dest=dest).
func (p *Parser) AddSubparsers(dest string, required bool) *Subparsers {
	s := &Subparsers{parent: p, parsers: map[string]*Parser{}}
	a := &Action{Dest: dest, Kind: SubparsersKind, Nargs: ParserN, Required: required, sub: s}
	s.action = a
	p.sub = s
	p.Add(a)
	a.Required = required
	return s
}

// AddParser is add_parser(); help may be "" for no help entry.
func (s *Subparsers) AddParser(name, usage, help string) *Parser {
	prog := s.parent.Prog + " " + name
	np := New(prog, usage, "")
	np.ErrorFunc = s.parent.ErrorFunc
	s.names = append(s.names, name)
	s.parsers[name] = np
	s.action.Choices = append(s.action.Choices, name)
	if help != "" {
		s.pseudo = append(s.pseudo, &Action{Dest: name, Metavar: name, Kind: choicesPseudo, HelpText: help})
	}
	return np
}

// Error reports a usage error and exits with status 2.
func (p *Parser) Error(msg string) {
	if p.ErrorFunc != nil {
		p.ErrorFunc(p, msg)
	}
	p.PrintUsage(pyio.Stderr)
	p.Exit(2, fmt.Sprintf("%s: error: %s\n", p.Prog, msg))
}

// Exit prints msg on standard error and exits.
func (p *Parser) Exit(code int, msg string) {
	if msg != "" {
		io.WriteString(pyio.Stderr, msg)
	}
	pyexc.Exit(code)
}

// PrintUsage writes the usage message.
func (p *Parser) PrintUsage(w io.Writer) { io.WriteString(w, p.FormatUsage()) }

// PrintHelp writes the help message.
func (p *Parser) PrintHelp(w io.Writer) { io.WriteString(w, p.FormatHelp()) }

// ParseArgs is parse_args().
func (p *Parser) ParseArgs(args []string) *Namespace {
	ns, extras := p.ParseKnownArgs(args, nil)
	if len(extras) > 0 {
		p.Error("unrecognized arguments: " + strings.Join(extras, " "))
	}
	return ns
}

// ParseKnownArgs is parse_known_args().
func (p *Parser) ParseKnownArgs(args []string, ns *Namespace) (*Namespace, []string) {
	if ns == nil {
		ns = NewNamespace()
	}
	for _, a := range p.actions {
		if a.Dest != "" && !ns.Has(a.Dest) && a.Default != Suppress {
			ns.Set(a.Dest, a.Default)
		}
	}
	for _, k := range p.defaultKeys {
		if !ns.Has(k) {
			ns.Set(k, p.defaults[k])
		}
	}
	extras, err := p.parseKnown(args, ns)
	if err != nil {
		p.Error(err.Error())
	}
	if ns.Has(unrecognizedAttr) {
		extras = append(extras, ns.Get(unrecognizedAttr).([]string)...)
		ns.Del(unrecognizedAttr)
	}
	return ns, extras
}

type optTuple struct {
	action   *Action
	opt      string
	sep      *string
	explicit *string
}

func strp(s string) *string { return &s }

func (p *Parser) parseOptional(arg string) ([]optTuple, error) {
	if arg == "" || arg[0] != '-' {
		return nil, nil
	}
	if a, ok := p.optMap[arg]; ok {
		return []optTuple{{a, arg, nil, nil}}, nil
	}
	if len(arg) == 1 {
		return nil, nil
	}
	if opt, explicit, found := strings.Cut(arg, "="); found {
		if a, ok := p.optMap[opt]; ok {
			return []optTuple{{a, opt, strp("="), strp(explicit)}}, nil
		}
	}
	tuples := p.optionTuples(arg)
	if len(tuples) > 0 {
		return tuples, nil
	}
	if negNumber.MatchString(arg) && !p.hasNegOpts {
		return nil, nil
	}
	if strings.Contains(arg, " ") {
		return nil, nil
	}
	return []optTuple{{nil, arg, nil, nil}}, nil
}

func (p *Parser) optionTuples(arg string) []optTuple {
	var result []optTuple
	if len(arg) > 1 && arg[1] == '-' {
		prefix, explicit, found := strings.Cut(arg, "=")
		var sep, exp *string
		if found {
			sep, exp = strp("="), strp(explicit)
		}
		for _, o := range p.optOrder {
			if strings.HasPrefix(o, prefix) {
				result = append(result, optTuple{p.optMap[o], o, sep, exp})
			}
		}
		return result
	}
	prefix, explicit, found := strings.Cut(arg, "=")
	var sep, exp *string
	if found {
		sep, exp = strp("="), strp(explicit)
	}
	short := arg[:2]
	shortExplicit := arg[2:]
	for _, o := range p.optOrder {
		if o == short {
			result = append(result, optTuple{p.optMap[o], o, strp(""), strp(shortExplicit)})
		} else if strings.HasPrefix(o, prefix) {
			result = append(result, optTuple{p.optMap[o], o, sep, exp})
		}
	}
	return result
}

func nargsPattern(a *Action) string {
	opt := len(a.Opts) > 0
	switch a.Nargs {
	case NargsNone:
		if opt {
			return "([A])"
		}
		return "(-*A-*)"
	case Optional:
		if opt {
			return "(A?)"
		}
		return "(-*A?-*)"
	case ZeroOrMore:
		if opt {
			return "(A*)"
		}
		return "(-*[A-]*)"
	case OneOrMore:
		if opt {
			return "(A+)"
		}
		return "(-*A[A-]*)"
	case ParserN:
		if opt {
			return "(A[AO]*)"
		}
		return "(-*A[-AO]*)"
	}
	n, _ := a.nargsInt()
	if opt {
		return fmt.Sprintf("([AO]{%d})", n)
	}
	return fmt.Sprintf("((?:-*A){%d}-*)", n)
}

func matchPrefix(pattern, s string) []int {
	re := regexp.MustCompile("^" + pattern)
	return re.FindStringSubmatchIndex(s)
}

func matchArgument(a *Action, pattern string) (int, error) {
	m := matchPrefix(nargsPattern(a), pattern)
	if m == nil {
		var msg string
		switch a.Nargs {
		case NargsNone:
			msg = "expected one argument"
		case Optional:
			msg = "expected at most one argument"
		case OneOrMore:
			msg = "expected at least one argument"
		default:
			n, _ := a.nargsInt()
			if n == 1 {
				msg = fmt.Sprintf("expected %d argument", n)
			} else {
				msg = fmt.Sprintf("expected %d arguments", n)
			}
		}
		return 0, &ArgumentError{a, msg}
	}
	return m[3] - m[2], nil
}

func matchArgumentsPartial(actions []*Action, pattern string) []int {
	for i := len(actions); i > 0; i-- {
		var pat strings.Builder
		for _, a := range actions[:i] {
			pat.WriteString(nargsPattern(a))
		}
		m := matchPrefix(pat.String(), pattern)
		if m != nil {
			var result []int
			for g := 1; g <= i; g++ {
				result = append(result, m[2*g+1]-m[2*g])
			}
			end := m[1]
			if end < len(pattern) && pattern[end] == 'O' {
				for len(result) > 0 && result[len(result)-1] == 0 {
					result = result[:len(result)-1]
				}
			}
			return result
		}
	}
	return nil
}

func (p *Parser) getValue(a *Action, s string) (any, error) {
	if a.Type == "int" {
		n, err := pyfmt.Int(s, 10)
		if err != nil {
			return nil, &ArgumentError{a, fmt.Sprintf("invalid int value: %s", pyfmt.Repr(s))}
		}
		return int(n), nil
	}
	return s, nil
}

func (p *Parser) checkValue(a *Action, v any) error {
	if a.Choices == nil {
		return nil
	}
	s := fmt.Sprint(v)
	for _, c := range a.Choices {
		if c == s {
			return nil
		}
	}
	quoted := make([]string, len(a.Choices))
	for i, c := range a.Choices {
		quoted[i] = pyfmt.Repr(c)
	}
	return &ArgumentError{a, fmt.Sprintf("invalid choice: %s (choose from %s)", pyfmt.Repr(s), strings.Join(quoted, ", "))}
}

func (p *Parser) getValues(a *Action, strs []string) (any, error) {
	switch {
	case len(strs) == 0 && a.Nargs == Optional:
		var v any
		if len(a.Opts) > 0 {
			v = a.Const
		} else {
			v = a.Default
		}
		if s, ok := v.(string); ok {
			val, err := p.getValue(a, s)
			if err != nil {
				return nil, err
			}
			if err := p.checkValue(a, val); err != nil {
				return nil, err
			}
			return val, nil
		}
		return v, nil
	case len(strs) == 0 && a.Nargs == ZeroOrMore && len(a.Opts) == 0:
		if a.Default != nil {
			return a.Default, nil
		}
		return []string{}, nil
	case len(strs) == 1 && (a.Nargs == NargsNone || a.Nargs == Optional):
		v, err := p.getValue(a, strs[0])
		if err != nil {
			return nil, err
		}
		if err := p.checkValue(a, v); err != nil {
			return nil, err
		}
		return v, nil
	case a.Nargs == ParserN:
		if err := p.checkValue(a, strs[0]); err != nil {
			return nil, err
		}
		return append([]string(nil), strs...), nil
	}
	for _, s := range strs {
		if err := p.checkValue(a, s); err != nil {
			return nil, err
		}
	}
	return append([]string{}, strs...), nil
}

func (p *Parser) callAction(a *Action, ns *Namespace, v any, opt string) error {
	switch a.Kind {
	case Store:
		ns.Set(a.Dest, v)
	case StoreConst, StoreTrue, StoreFalse:
		ns.Set(a.Dest, a.Const)
	case Help:
		p.PrintHelp(pyio.Stdout)
		p.Exit(0, "")
	case Custom:
		return a.Call(p, ns, v, opt)
	case SubparsersKind:
		vals := v.([]string)
		name := vals[0]
		if a.Dest != "" {
			ns.Set(a.Dest, name)
		}
		sp := a.sub.parsers[name]
		subns, rest := sp.ParseKnownArgs(vals[1:], nil)
		for _, k := range subns.Keys() {
			ns.Set(k, subns.Get(k))
		}
		if len(rest) > 0 {
			var cur []string
			if ns.Has(unrecognizedAttr) {
				cur = ns.Get(unrecognizedAttr).([]string)
			}
			ns.Set(unrecognizedAttr, append(cur, rest...))
		}
	}
	return nil
}

func (p *Parser) positionals() []*Action {
	var r []*Action
	for _, a := range p.actions {
		if len(a.Opts) == 0 {
			r = append(r, a)
		}
	}
	return r
}

func (p *Parser) parseKnown(args []string, ns *Namespace) ([]string, error) {
	conflicts := map[*Action][]*Action{}
	for _, g := range p.groups {
		for i, a := range g.actions {
			conflicts[a] = append(conflicts[a], g.actions[:i]...)
			conflicts[a] = append(conflicts[a], g.actions[i+1:]...)
		}
	}

	optIdx := map[int][]optTuple{}
	var pat strings.Builder
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			pat.WriteByte('-')
			for i++; i < len(args); i++ {
				pat.WriteByte('A')
			}
			break
		}
		tuples, err := p.parseOptional(args[i])
		if err != nil {
			return nil, err
		}
		if tuples == nil {
			pat.WriteByte('A')
		} else {
			optIdx[i] = tuples
			pat.WriteByte('O')
		}
	}
	pattern := pat.String()

	seen := map[*Action]bool{}
	seenNonDefault := map[*Action]bool{}

	takeAction := func(a *Action, strs []string, opt string) error {
		seen[a] = true
		v, err := p.getValues(a, strs)
		if err != nil {
			return err
		}
		if len(a.Opts) > 0 || len(strs) > 0 {
			seenNonDefault[a] = true
			for _, c := range conflicts[a] {
				if seenNonDefault[c] {
					return &ArgumentError{a, "not allowed with argument " + actionName(c)}
				}
			}
		}
		if v != Suppress {
			return p.callAction(a, ns, v, opt)
		}
		return nil
	}

	var extras []string

	consumeOptional := func(start int) (int, error) {
		tuples := optIdx[start]
		if len(tuples) > 1 {
			opts := make([]string, len(tuples))
			for i, t := range tuples {
				opts[i] = t.opt
			}
			return 0, &ArgumentError{nil, fmt.Sprintf("ambiguous option: %s could match %s", args[start], strings.Join(opts, ", "))}
		}
		t := tuples[0]
		action, opt, sep, explicit := t.action, t.opt, t.sep, t.explicit
		type at struct {
			a    *Action
			args []string
			opt  string
		}
		var tuplesToRun []at
		var stop int
		for {
			if action == nil {
				extras = append(extras, args[start])
				return start + 1, nil
			}
			if explicit != nil {
				count, err := matchArgument(action, "A")
				if err != nil {
					// e.g. nargs '+' never fails on "A"; keep going
					count = -1
				}
				if count == 0 && opt[1] != '-' && *explicit != "" {
					if (sep != nil && *sep != "") || (*explicit)[0] == '-' {
						return 0, &ArgumentError{action, "ignored explicit argument " + pyfmt.Repr(*explicit)}
					}
					tuplesToRun = append(tuplesToRun, at{action, nil, opt})
					ch := opt[:1]
					opt = ch + (*explicit)[:1]
					if a2, ok := p.optMap[opt]; ok {
						action = a2
						rest := (*explicit)[1:]
						switch {
						case rest == "":
							sep, explicit = nil, nil
						case rest[0] == '=':
							sep, explicit = strp("="), strp(rest[1:])
						default:
							sep, explicit = strp(""), strp(rest)
						}
					} else {
						extras = append(extras, ch+*explicit)
						stop = start + 1
						break
					}
				} else if count == 1 {
					stop = start + 1
					tuplesToRun = append(tuplesToRun, at{action, []string{*explicit}, opt})
					break
				} else {
					return 0, &ArgumentError{action, "ignored explicit argument " + pyfmt.Repr(*explicit)}
				}
			} else {
				s := start + 1
				count, err := matchArgument(action, pattern[s:])
				if err != nil {
					return 0, err
				}
				stop = s + count
				tuplesToRun = append(tuplesToRun, at{action, append([]string(nil), args[s:stop]...), opt})
				break
			}
		}
		for _, t := range tuplesToRun {
			if err := takeAction(t.a, t.args, t.opt); err != nil {
				return 0, err
			}
		}
		return stop, nil
	}

	positionals := p.positionals()
	consumePositionals := func(start int) (int, error) {
		counts := matchArgumentsPartial(positionals, pattern[start:])
		for i, count := range counts {
			a := positionals[i]
			strs := append([]string(nil), args[start:start+count]...)
			if a.Nargs == ParserN {
				if start < len(pattern) && pattern[start] == '-' {
					strs = strs[1:]
				}
			} else if strings.Contains(pattern[start:start+count], "-") {
				for j, s := range strs {
					if s == "--" {
						strs = append(strs[:j], strs[j+1:]...)
						break
					}
				}
			}
			start += count
			if err := takeAction(a, strs, ""); err != nil {
				return 0, err
			}
		}
		positionals = positionals[len(counts):]
		return start, nil
	}

	maxOpt := -1
	for i := range optIdx {
		if i > maxOpt {
			maxOpt = i
		}
	}
	start := 0
	for start <= maxOpt {
		next := start
		for next <= maxOpt {
			if _, ok := optIdx[next]; ok {
				break
			}
			next++
		}
		if start != next {
			end, err := consumePositionals(start)
			if err != nil {
				return nil, err
			}
			if end > start {
				start = end
				continue
			}
			start = end
		}
		if _, ok := optIdx[start]; !ok {
			extras = append(extras, args[start:next]...)
			start = next
		}
		var err error
		start, err = consumeOptional(start)
		if err != nil {
			return nil, err
		}
	}
	stop, err := consumePositionals(start)
	if err != nil {
		return nil, err
	}
	extras = append(extras, args[stop:]...)

	var required []string
	for _, a := range p.actions {
		if !seen[a] && a.Required {
			required = append(required, actionName(a))
		}
	}
	if len(required) > 0 {
		return nil, &ArgumentError{nil, "the following arguments are required: " + strings.Join(required, ", ")}
	}
	for _, g := range p.groups {
		if !g.Required {
			continue
		}
		found := false
		for _, a := range g.actions {
			if seenNonDefault[a] {
				found = true
				break
			}
		}
		if !found {
			var names []string
			for _, a := range g.actions {
				names = append(names, actionName(a))
			}
			return nil, &ArgumentError{nil, "one of the arguments " + strings.Join(names, " ") + " is required"}
		}
	}
	return extras, nil
}
