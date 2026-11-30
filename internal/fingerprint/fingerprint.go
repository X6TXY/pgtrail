// Package fingerprint reduces a SQL statement to a stable key: the same query gives the same fingerprint
// whatever its values, whitespace and list lengths are.
//
// The fingerprint is the join key between a Postgres log record, a database span in a trace and a
// pg_stat_statements row, so the algorithm must change in all of those places at once. The steps and their
// order are fixed by testdata/golden/fingerprint.json.
package fingerprint

import (
	"crypto/sha1"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/X6TXY/pgtrail/internal/text"
)

var (
	blockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	lineComment  = regexp.MustCompile(`--[^\n]*`)
	quoted       = regexp.MustCompile(`'(?:[^']|'')*'`)
	param        = regexp.MustCompile(`\$` + text.Digit + `+`)
	spaces       = regexp.MustCompile(`[` + text.Space + `]+`)
	// Whitespace is already collapsed to single spaces when these run
	parenList   = regexp.MustCompile(`\( *\?(?: *, *\?)* *\)`) // in ($1, $2, …)
	bracketList = regexp.MustCompile(`\[ *\?(?: *, *\?)* *\]`) // array[$1, $2, …]
	valueTuples = regexp.MustCompile(`\(\?\)(?: *, *\(\?\))+`) // values ($1, $2), ($3, $4)
	literals    = [...]string{"null", "true", "false"}
)

// Of returns the 16 hex character fingerprint of a SQL statement.
func Of(sql string) string {
	sum := sha1.Sum([]byte(Normalize(sql)))
	return hex.EncodeToString(sum[:])[:16]
}

// Normalize returns the canonical text that the fingerprint is a hash of.
func Normalize(sql string) string {
	s := text.Unescape(sql)
	s = blockComment.ReplaceAllLiteralString(s, " ")
	s = lineComment.ReplaceAllLiteralString(s, " ")
	s = quoted.ReplaceAllLiteralString(s, "?")
	s = param.ReplaceAllLiteralString(s, "?")
	s = replaceNumbers(s)
	s = strings.Trim(spaces.ReplaceAllLiteralString(s, " "), " ")
	s = lower(s)
	s = strings.Trim(strings.TrimRight(s, ";"), " ")
	s = replaceLiterals(s)
	s = parenList.ReplaceAllLiteralString(s, "(?)")
	s = bracketList.ReplaceAllLiteralString(s, "[?]")
	s = valueTuples.ReplaceAllLiteralString(s, "(?)")
	return collapseTuples(s)
}

// lower is full Unicode lowercasing except for the context-dependent Greek final sigma.
func lower(s string) string {
	return strings.ToLower(strings.ReplaceAll(s, "İ", "i̇"))
}

func boundary(r rune) bool {
	return r == '"' || text.IsWord(r)
}

// replaceNumbers replaces numeric literals with "?", leaving digits that are part of a name (t1, "a"1, x.5)
// or that follow a placeholder. Equivalent to (?<![\w"$.?])-?\d+(?:\.\d+)?(?![\w"]).
func replaceNumbers(s string) string {
	runes := []rune(s)
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(runes); {
		if end := numberEnd(runes, i); end > i {
			out.WriteByte('?')
			i = end
			continue
		}
		out.WriteRune(runes[i])
		i++
	}
	return out.String()
}

// numberEnd returns the end of the numeric literal starting at i, or i when there is none.
func numberEnd(r []rune, i int) int {
	if i > 0 {
		if p := r[i-1]; boundary(p) || p == '$' || p == '.' || p == '?' {
			return i
		}
	}
	digits := i
	if r[digits] == '-' {
		digits++
	}
	end := digits
	for end < len(r) && text.IsDigit(r[end]) {
		end++
	}
	if end == digits {
		return i
	}
	if end < len(r) && r[end] == '.' {
		fraction := end + 1
		for fraction < len(r) && text.IsDigit(r[fraction]) {
			fraction++
		}
		if fraction > end+1 && (fraction == len(r) || !boundary(r[fraction])) {
			return fraction
		}
	}
	// "1.5x" keeps ".5x" as a name but still loses the leading 1
	if end == len(r) || !boundary(r[end]) {
		return end
	}
	return i
}

// replaceLiterals replaces the keywords null, true and false with "?" where they stand alone.
// Equivalent to (?<![\w"])(?:null|true|false)(?![\w"]) on lowercased text.
func replaceLiterals(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if n := literalLen(s, i); n > 0 {
			out.WriteByte('?')
			i += n
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

func literalLen(s string, i int) int {
	if c := s[i]; c != 'n' && c != 't' && c != 'f' {
		return 0
	}
	for _, word := range literals {
		if !strings.HasPrefix(s[i:], word) {
			continue
		}
		if before, size := utf8.DecodeLastRuneInString(s[:i]); size > 0 && boundary(before) {
			return 0
		}
		if after, size := utf8.DecodeRuneInString(s[i+len(word):]); size > 0 && boundary(after) {
			return 0
		}
		return len(word)
	}
	return 0
}

// collapseTuples keeps one of several identical parenthesised groups in a row:
// values (?, ?::jsonb, now()), (?, ?::jsonb, now()) is the same query however many rows it inserts.
// Equivalent to (\((?:[^()]|\([^()]*\))*\))(?:\s*,\s*\1)+ → \1, which needs a backreference.
func collapseTuples(s string) string {
	if !strings.Contains(s, "),") && !strings.Contains(s, ") ,") {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '(' {
			if end := groupEnd(s, i); end > 0 {
				group := s[i:end]
				next, repeats := end, 0
				for {
					j := skipSpaces(s, next)
					if j == len(s) || s[j] != ',' {
						break
					}
					j = skipSpaces(s, j+1)
					if !strings.HasPrefix(s[j:], group) {
						break
					}
					next = j + len(group)
					repeats++
				}
				if repeats > 0 {
					out.WriteString(group)
					i = next
					continue
				}
			}
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

func skipSpaces(s string, i int) int {
	for i < len(s) && s[i] == ' ' {
		i++
	}
	return i
}

// groupEnd returns the index after the ")" closing the group that opens at i, or 0 when the group is
// unbalanced or nests more than one level deep.
func groupEnd(s string, i int) int {
	for j := i + 1; j < len(s); {
		switch s[j] {
		case ')':
			return j + 1
		case '(':
			inner := j + 1
			for inner < len(s) && s[inner] != '(' && s[inner] != ')' {
				inner++
			}
			if inner == len(s) || s[inner] != ')' {
				return 0
			}
			j = inner + 1
		default:
			j++
		}
	}
	return 0
}
