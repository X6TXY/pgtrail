// Package text holds the character classes and string helpers shared by the parsers.
//
// Lengths and classes follow Unicode code points rather than bytes, so that mask sizes, truncation limits and
// query fingerprints agree with other implementations of the same algorithm.
package text

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// Space is the inside of a character class matching Unicode whitespace, including the ASCII separators
	// 0x1c–0x1f that the rsyslog octal escapes can produce.
	Space = `\t\n\v\f\r \x1c-\x1f\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`
	// Digit matches a decimal digit in any script.
	Digit = `\p{Nd}`
)

func IsSpace(r rune) bool {
	return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
}

// IsWord reports whether r can be part of an identifier: a letter, a number or an underscore.
func IsWord(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r)
}

func IsDigit(r rune) bool {
	return unicode.IsDigit(r)
}

func TrimSpace(s string) string {
	return strings.TrimFunc(s, IsSpace)
}

// Len is the length of s in code points.
func Len(s string) int {
	return utf8.RuneCountInString(s)
}

// Truncate returns at most n code points of s.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	count := 0
	for i := range s {
		if count == n {
			return s[:i]
		}
		count++
	}
	return s
}

var octalEscape = regexp.MustCompile(`#(0[0-3][0-7])`)

// Unescape decodes control characters that rsyslog writes as #ooo: #011 is a tab, #012 a line feed.
func Unescape(s string) string {
	if !strings.Contains(s, "#0") {
		return s
	}
	return octalEscape.ReplaceAllStringFunc(s, func(m string) string {
		return string(rune((m[2]-'0')<<3 | (m[3] - '0')))
	})
}
