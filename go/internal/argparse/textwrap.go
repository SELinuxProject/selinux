// SPDX-License-Identifier: GPL-2.0-or-later

package argparse

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file reproduces the parts of Python's textwrap module that
// argparse uses to format help text.

func rlen(s string) int { return utf8.RuneCountInString(s) }

func isLetter(r rune) bool { return unicode.IsLetter(r) }

// splitChunks splits text into whitespace and word chunks; words are
// additionally split after hyphens between letters, like textwrap's
// wordsep_re with break_on_hyphens=True.
func splitChunks(text string) []string {
	var chunks []string
	rs := []rune(text)
	i := 0
	for i < len(rs) {
		j := i
		if unicode.IsSpace(rs[i]) {
			for j < len(rs) && unicode.IsSpace(rs[j]) {
				j++
			}
			chunks = append(chunks, string(rs[i:j]))
			i = j
			continue
		}
		start := i
		for j < len(rs) && !unicode.IsSpace(rs[j]) {
			if rs[j] == '-' && j > start {
				before2 := j >= start+2 && isLetter(rs[j-1]) && isLetter(rs[j-2])
				before3 := j >= start+3 && isLetter(rs[j-1]) && rs[j-2] == '-' && isLetter(rs[j-3])
				after := false
				if j+1 < len(rs) && isLetter(rs[j+1]) {
					if j+2 < len(rs) && (isLetter(rs[j+2]) || (rs[j+2] == '-' && j+3 < len(rs) && isLetter(rs[j+3]))) {
						after = true
					}
				}
				if (before2 || before3) && after {
					chunks = append(chunks, string(rs[start:j+1]))
					start = j + 1
				}
			}
			j++
		}
		chunks = append(chunks, string(rs[start:j]))
		i = j
	}
	return chunks
}

// wrap is textwrap.wrap(text, width) with the default options.
func wrap(text string, width int) []string {
	return wrapIndent(text, width, "", "")
}

func wrapIndent(text string, width int, initialIndent, subsequentIndent string) []string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, text)
	chunks := splitChunks(text)
	// reverse for popping from the end
	for i, j := 0, len(chunks)-1; i < j; i, j = i+1, j-1 {
		chunks[i], chunks[j] = chunks[j], chunks[i]
	}
	var lines []string
	for len(chunks) > 0 {
		var cur []string
		curLen := 0
		indent := subsequentIndent
		if len(lines) == 0 {
			indent = initialIndent
		}
		w := width - rlen(indent)
		if strings.TrimSpace(chunks[len(chunks)-1]) == "" && len(lines) > 0 {
			chunks = chunks[:len(chunks)-1]
		}
		for len(chunks) > 0 {
			l := rlen(chunks[len(chunks)-1])
			if curLen+l <= w {
				cur = append(cur, chunks[len(chunks)-1])
				chunks = chunks[:len(chunks)-1]
				curLen += l
			} else {
				break
			}
		}
		if len(chunks) > 0 && rlen(chunks[len(chunks)-1]) > w {
			spaceLeft := w - curLen
			if w < 1 {
				spaceLeft = 1
			}
			chunk := []rune(chunks[len(chunks)-1])
			end := spaceLeft
			if len(chunk) > spaceLeft {
				hyphen := -1
				for k := spaceLeft - 1; k >= 0; k-- {
					if chunk[k] == '-' {
						hyphen = k
						break
					}
				}
				if hyphen > 0 && strings.Trim(string(chunk[:hyphen]), "-") != "" {
					end = hyphen + 1
				}
			}
			cur = append(cur, string(chunk[:end]))
			chunks[len(chunks)-1] = string(chunk[end:])
		}
		if len(cur) > 0 && strings.TrimSpace(cur[len(cur)-1]) == "" {
			curLen -= rlen(cur[len(cur)-1])
			cur = cur[:len(cur)-1]
		}
		if len(cur) > 0 {
			lines = append(lines, indent+strings.Join(cur, ""))
		}
	}
	return lines
}
