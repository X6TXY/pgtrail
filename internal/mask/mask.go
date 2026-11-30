// Package mask removes customer data from the bind parameters that Postgres logs with a slow statement
// (DETAIL:  parameters: $1 = '…').
//
// Numbers, UUIDs, booleans, dates, enum-like constants and NULL stay, because the query can be replayed with
// them. Free text and JSON become '<text:length>' and '<json:length>'. A value that contains a line break
// arrives as several messages: the continuation is masked whole until its quote closes.
package mask

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/X6TXY/pgtrail/internal/text"
)

const d = text.Digit

var (
	params   = regexp.MustCompile(`DETAIL:  [Pp]arameters: `)
	newEntry = regexp.MustCompile(`^[` + text.Space + `]*` + d + `{4}-` + d + d + `-` + d + d + ` ` + d + d + `:` + d + d + `:` + d + d)
	safe     = regexp.MustCompile(`^(?:` +
		`-?` + d + `+(\.` + d + `+)?` + // numbers
		`|[tf]` + // boolean
		`|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}` + // uuid
		`|` + d + `{4}-` + d + d + `-` + d + d + // date and time
		`([ T]` + d + d + `:` + d + d + `(:` + d + d + `(\.` + d + `+)?)?([+-]` + d + d + `(:?` + d + d + `)?|Z)?)?` +
		`|[A-Z][A-Z0-9_]{0,63}` + // enum: ACTIVE, MIN_PRICE
		`)$`)
)

// Value returns a parameter value as it may be logged, in quotes.
func Value(value string) string {
	if safe.MatchString(value) {
		return "'" + value + "'"
	}
	kind := "text"
	// An empty value counts as json: kept as in the reference implementation so outputs stay comparable
	if value == "" || value[0] == '[' || value[0] == '{' {
		kind = "json"
	}
	return fmt.Sprintf("'<%s:%d>'", kind, text.Len(value))
}

// Quoted masks the quoted values in s. open means s starts inside a value begun in an earlier message.
// It returns the masked text and whether a quote is still open at the end.
func Quoted(s string, open bool) (string, bool) {
	var out strings.Builder
	i := 0
	if open {
		end := closingQuote(s, 0)
		if end < 0 {
			return fmt.Sprintf("<masked:%d>", text.Len(s)), true
		}
		fmt.Fprintf(&out, "<masked:%d>'", text.Len(s[:end]))
		i = end + 1
	}
	for i < len(s) {
		start := strings.IndexByte(s[i:], '\'')
		if start < 0 {
			out.WriteString(s[i:])
			break
		}
		start += i
		out.WriteString(s[i:start])
		end := closingQuote(s, start+1)
		if end < 0 {
			// The value continues in the next message or was cut off by a length limit
			fmt.Fprintf(&out, "'<masked:%d>", text.Len(s[start+1:]))
			return out.String(), true
		}
		out.WriteString(Value(strings.ReplaceAll(s[start+1:end], "''", "'")))
		i = end + 1
	}
	return out.String(), false
}

// closingQuote returns the index of the first quote at or after i that is not doubled, or -1.
func closingQuote(s string, i int) int {
	for i <= len(s) {
		j := strings.IndexByte(s[i:], '\'')
		if j < 0 {
			return -1
		}
		j += i
		if j+1 < len(s) && s[j+1] == '\'' {
			i = j + 2
			continue
		}
		return j
	}
	return -1
}

// Masker remembers, per backend pid, that the last message ended inside a parameter value.
type Masker struct {
	open map[string]bool
}

func NewMasker() *Masker {
	return &Masker{open: map[string]bool{}}
}

// Message returns one log message of the backend pid with parameter values masked.
func (m *Masker) Message(pid, msg string) string {
	// A new Postgres entry starts with a date. A value cut off by a length limit never gets its closing
	// quote: it must not mask the entry that follows
	if newEntry.MatchString(msg) {
		delete(m.open, pid)
	}
	if found := params.FindStringIndex(msg); found != nil {
		masked, open := Quoted(msg[found[1]:], false)
		m.set(pid, open)
		return msg[:found[1]] + masked
	}
	if m.open[pid] {
		masked, open := Quoted(msg, true)
		m.set(pid, open)
		return masked
	}
	return msg
}

// Reset forgets an open value of the backend: its next message starts a new log entry.
func (m *Masker) Reset(pid string) {
	delete(m.open, pid)
}

func (m *Masker) set(pid string, open bool) {
	if open {
		m.open[pid] = true
	} else {
		delete(m.open, pid)
	}
}
