// SPDX-License-Identifier: GPL-2.0-or-later

package argparse

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/SELinuxProject/selinux/go/internal/pyio"
)

// This file reproduces argparse.HelpFormatter.

type formatter struct {
	prog            string
	indentIncrement int
	maxHelpPosition int
	width           int
	currentIndent   int
	actionMaxLength int
}

func newFormatter(prog string) *formatter {
	width := pyio.TerminalColumns() - 2
	mhp := 24
	if m := width - 20; m < mhp {
		mhp = m
		if mhp < 4 {
			mhp = 4
		}
	}
	return &formatter{prog: prog, indentIncrement: 2, maxHelpPosition: mhp, width: width}
}

// pyPercent applies Python's "%" formatting with a mapping, for the
// "%(name)s" and "%%" forms used in argparse strings.
var pctRe = regexp.MustCompile(`%(\(([a-z_]+)\))?s|%%`)

func pyPercent(s string, params map[string]string) string {
	return pctRe.ReplaceAllStringFunc(s, func(m string) string {
		if m == "%%" {
			return "%"
		}
		name := pctRe.FindStringSubmatch(m)[2]
		if v, ok := params[name]; ok {
			return v
		}
		return m
	})
}

func (f *formatter) metavar(a *Action, def string) string {
	if a.Metavar != "" {
		return a.Metavar
	}
	if a.Choices != nil {
		return "{" + strings.Join(a.Choices, ",") + "}"
	}
	return def
}

func (f *formatter) formatArgs(a *Action, def string) string {
	m := f.metavar(a, def)
	switch a.Nargs {
	case NargsNone:
		return m
	case Optional:
		return "[" + m + "]"
	case ZeroOrMore:
		return "[" + m + " ...]"
	case OneOrMore:
		return m + " [" + m + " ...]"
	case ParserN:
		return m + " ..."
	}
	n, _ := a.nargsInt()
	parts := make([]string, n)
	for i := range parts {
		parts[i] = m
	}
	return strings.Join(parts, " ")
}

func defaultOptMetavar(a *Action) string { return strings.ToUpper(a.Dest) }

func (f *formatter) invocation(a *Action) string {
	if len(a.Opts) == 0 {
		return f.metavar(a, a.Dest)
	}
	if a.Nargs == "0" {
		return strings.Join(a.Opts, ", ")
	}
	return strings.Join(a.Opts, ", ") + " " + f.formatArgs(a, defaultOptMetavar(a))
}

func (f *formatter) usageParts(actions []*Action, groups []*Group, optCount int) ([]string, int) {
	groupActions := map[*Action]bool{}
	type span struct{ start, end int }
	inserts := map[span]*Group{}
	var spans []span
	for _, g := range groups {
		if len(g.actions) == 0 {
			continue
		}
		start := -1
		for i, a := range actions {
			if a == g.actions[0] {
				start = i
				break
			}
		}
		if start < 0 {
			continue
		}
		end := start + len(g.actions)
		if end <= len(actions) {
			same := true
			for i, a := range g.actions {
				if actions[start+i] != a {
					same = false
					break
				}
			}
			if same {
				for _, a := range g.actions {
					groupActions[a] = true
				}
				inserts[span{start, end}] = g
				spans = append(spans, span{start, end})
			}
		}
	}
	parts := make([]*string, len(actions))
	for i, a := range actions {
		var part string
		if len(a.Opts) == 0 {
			part = f.formatArgs(a, a.Dest)
			if groupActions[a] && strings.HasPrefix(part, "[") && strings.HasSuffix(part, "]") {
				part = part[1 : len(part)-1]
			}
		} else {
			o := a.Opts[0]
			if a.Nargs == "0" {
				part = o
			} else {
				part = o + " " + f.formatArgs(a, defaultOptMetavar(a))
			}
			if !a.Required && !groupActions[a] {
				part = "[" + part + "]"
			}
		}
		parts[i] = &part
	}
	// process groups from the last one
	for i := 0; i < len(spans); i++ {
		for j := i + 1; j < len(spans); j++ {
			if spans[j].start > spans[i].start || (spans[j].start == spans[i].start && spans[j].end > spans[i].end) {
				spans[i], spans[j] = spans[j], spans[i]
			}
		}
	}
	inserted := map[int]bool{}
	for _, sp := range spans {
		g := inserts[sp]
		var gp []string
		for _, p := range parts[sp.start:sp.end] {
			if p != nil {
				gp = append(gp, *p)
			}
		}
		open, close := "[", "]"
		if g.Required {
			if len(gp) > 1 {
				open, close = "(", ")"
			} else {
				open, close = "", ""
			}
		}
		gp[0] = open + gp[0]
		gp[len(gp)-1] = gp[len(gp)-1] + close
		for k, part := range gp[:len(gp)-1] {
			idx := sp.start + k
			if !inserted[idx] {
				s := part + " |"
				parts[idx] = &s
				inserted[idx] = true
			}
		}
		last := gp[len(gp)-1]
		parts[sp.start+len(gp)-1] = &last
		for k := sp.start + len(gp); k < sp.end; k++ {
			parts[k] = nil
		}
	}
	posStart := 0
	for _, p := range parts[:optCount] {
		if p != nil {
			posStart++
		}
	}
	var out []string
	for _, p := range parts {
		if p != nil {
			out = append(out, *p)
		}
	}
	return out, posStart
}

func (f *formatter) formatUsage(p *Parser) string {
	prefix := "usage: "
	var usage string
	if p.Usage != "" {
		usage = pyPercent(p.Usage, map[string]string{"prog": f.prog})
	} else {
		prog := f.prog
		var opts, pos []*Action
		for _, a := range p.actions {
			if len(a.Opts) > 0 {
				opts = append(opts, a)
			} else {
				pos = append(pos, a)
			}
		}
		all := append(append([]*Action{}, opts...), pos...)
		parts, posStart := f.usageParts(all, p.groups, len(opts))
		usage = prog
		if len(parts) > 0 {
			usage += " " + strings.Join(parts, " ")
		}
		textWidth := f.width - f.currentIndent
		if rlen(prefix)+rlen(usage) > textWidth {
			optParts := parts[:posStart]
			posParts := parts[posStart:]
			getLines := func(parts []string, indent string, prefix *string) []string {
				var lines []string
				var line []string
				indentLen := rlen(indent)
				lineLen := indentLen - 1
				if prefix != nil {
					lineLen = rlen(*prefix) - 1
				}
				for _, part := range parts {
					if lineLen+1+rlen(part) > textWidth && len(line) > 0 {
						lines = append(lines, indent+strings.Join(line, " "))
						line = nil
						lineLen = indentLen - 1
					}
					line = append(line, part)
					lineLen += rlen(part) + 1
				}
				if len(line) > 0 {
					lines = append(lines, indent+strings.Join(line, " "))
				}
				if prefix != nil {
					lines[0] = lines[0][indentLen:]
				}
				return lines
			}
			var lines []string
			if float64(rlen(prefix)+rlen(prog)) <= 0.75*float64(textWidth) {
				indent := strings.Repeat(" ", rlen(prefix)+rlen(prog)+1)
				if len(optParts) > 0 {
					lines = getLines(append([]string{prog}, optParts...), indent, &prefix)
					lines = append(lines, getLines(posParts, indent, nil)...)
				} else if len(posParts) > 0 {
					lines = getLines(append([]string{prog}, posParts...), indent, &prefix)
				} else {
					lines = []string{prog}
				}
			} else {
				indent := strings.Repeat(" ", rlen(prefix))
				lines = getLines(append(append([]string{}, optParts...), posParts...), indent, nil)
				if len(lines) > 1 {
					lines = nil
					lines = append(lines, getLines(optParts, indent, nil)...)
					lines = append(lines, getLines(posParts, indent, nil)...)
				}
				lines = append([]string{prog}, lines...)
			}
			usage = strings.Join(lines, "\n")
		}
	}
	return prefix + usage + "\n\n"
}

func (f *formatter) formatText(text string) string {
	text = pyPercent(text, map[string]string{"prog": f.prog})
	w := f.width - f.currentIndent
	if w < 11 {
		w = 11
	}
	indent := strings.Repeat(" ", f.currentIndent)
	text = strings.Join(strings.Fields(text), " ")
	return strings.Join(wrapIndent(text, w, indent, indent), "\n") + "\n\n"
}

func (f *formatter) subactions(a *Action) []*Action {
	if a.Kind == SubparsersKind {
		return a.sub.pseudo
	}
	return nil
}

func (f *formatter) addArgument(a *Action) {
	l := rlen(f.invocation(a)) + f.currentIndent
	if l > f.actionMaxLength {
		f.actionMaxLength = l
	}
	f.currentIndent += f.indentIncrement
	for _, s := range f.subactions(a) {
		if l := rlen(f.invocation(s)) + f.currentIndent; l > f.actionMaxLength {
			f.actionMaxLength = l
		}
	}
	f.currentIndent -= f.indentIncrement
}

func (f *formatter) expandHelp(a *Action) string {
	params := map[string]string{"prog": f.prog, "dest": a.Dest}
	if a.Default != nil && a.Default != Suppress {
		params["default"] = fmt.Sprint(a.Default)
	} else if a.Default == nil {
		params["default"] = "None"
	}
	if a.Choices != nil {
		params["choices"] = strings.Join(a.Choices, ", ")
	}
	if a.Metavar != "" {
		params["metavar"] = a.Metavar
	}
	return pyPercent(a.HelpText, params)
}

func (f *formatter) formatAction(a *Action) string {
	helpPosition := f.actionMaxLength + 2
	if helpPosition > f.maxHelpPosition {
		helpPosition = f.maxHelpPosition
	}
	helpWidth := f.width - helpPosition
	if helpWidth < 11 {
		helpWidth = 11
	}
	actionWidth := helpPosition - f.currentIndent - 2
	header := f.invocation(a)
	indentFirst := 0
	var b strings.Builder
	ind := strings.Repeat(" ", f.currentIndent)
	switch {
	case a.HelpText == "":
		b.WriteString(ind + header + "\n")
	case rlen(header) <= actionWidth:
		b.WriteString(ind + header + strings.Repeat(" ", actionWidth-rlen(header)) + "  ")
	default:
		b.WriteString(ind + header + "\n")
		indentFirst = helpPosition
	}
	if strings.TrimSpace(a.HelpText) != "" {
		text := f.expandHelp(a)
		text = strings.Join(strings.Fields(text), " ")
		lines := wrap(text, helpWidth)
		if len(lines) > 0 {
			b.WriteString(strings.Repeat(" ", indentFirst) + lines[0] + "\n")
			for _, l := range lines[1:] {
				b.WriteString(strings.Repeat(" ", helpPosition) + l + "\n")
			}
		}
	}
	f.currentIndent += f.indentIncrement
	for _, s := range f.subactions(a) {
		b.WriteString(f.formatAction(s))
	}
	f.currentIndent -= f.indentIncrement
	return b.String()
}

// FormatUsage returns the usage message.
func (p *Parser) FormatUsage() string {
	f := newFormatter(p.Prog)
	return finish(f.formatUsage(p))
}

var longBreak = regexp.MustCompile(`\n\n\n+`)

func finish(s string) string {
	if s == "" {
		return s
	}
	s = longBreak.ReplaceAllString(s, "\n\n")
	return strings.Trim(s, "\n") + "\n"
}

// FormatHelp returns the help message.
func (p *Parser) FormatHelp() string {
	f := newFormatter(p.Prog)
	var b strings.Builder
	b.WriteString(f.formatUsage(p))
	if p.Description != "" {
		b.WriteString(f.formatText(p.Description))
	}
	section := func(title string, actions []*Action) {
		if len(actions) == 0 {
			return
		}
		f.currentIndent += f.indentIncrement
		for _, a := range actions {
			f.addArgument(a)
		}
		var items strings.Builder
		for _, a := range actions {
			items.WriteString(f.formatAction(a))
		}
		f.currentIndent -= f.indentIncrement
		if items.Len() == 0 {
			return
		}
		b.WriteString("\n" + strings.Repeat(" ", f.currentIndent) + title + ":\n" + items.String() + "\n")
	}
	var pos, opts []*Action
	for _, a := range p.actions {
		if len(a.Opts) == 0 {
			pos = append(pos, a)
		} else {
			opts = append(opts, a)
		}
	}
	// action_max_length is shared between the sections
	f.currentIndent += f.indentIncrement
	for _, a := range append(append([]*Action{}, pos...), opts...) {
		f.addArgument(a)
	}
	f.currentIndent -= f.indentIncrement
	section("positional arguments", pos)
	section("options", opts)
	return finish(b.String())
}
