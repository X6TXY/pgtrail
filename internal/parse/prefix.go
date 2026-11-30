package parse

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/X6TXY/pgtrail/internal/text"
)

// DefaultPrefix is the log_line_prefix assumed when none is configured.
const DefaultPrefix = "%m [%p] %q[user=%u,db=%d,app=%a] "

// Head is the first line of a Postgres log entry, split by log_line_prefix.
type Head struct {
	// Time and PID are empty when the prefix has no %m, %t or %p
	Time, PID     string
	User, DB, App string
	Level, Text   string
}

// Prefix recognises the first line of a log entry for one log_line_prefix setting.
type Prefix struct {
	re                                    *regexp.Regexp
	time, pid, user, db, app, level, text int
}

const timestamp = `\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)? \S+`

// Escapes of log_line_prefix → pattern. Free text fields are matched lazily up to the literal that follows.
var escapes = map[byte]string{
	'a': `.*?`, 'u': `.*?`, 'd': `.*?`, 'r': `.*?`, 'h': `.*?`, 'b': `.*?`, 'i': `.*?`, 'L': `.*?`,
	'p': `\d+`, 'P': `\d*`, 'l': `\d+`, 'x': `\d+`, 'Q': `-?\d+`,
	't': timestamp, 'm': timestamp, 's': timestamp, 'n': `\d+(?:\.\d+)?`,
	'e': `[0-9A-Z]{5}`, 'c': `[0-9a-f]+\.[0-9a-f]+`, 'v': `(?:\d+/\d+)?`,
}

var named = map[byte]string{'a': "app", 'u': "user", 'd': "db", 'p': "pid", 'm': "time", 't': "time"}

// CompilePrefix builds the matcher for a log_line_prefix value as set in postgresql.conf.
func CompilePrefix(prefix string) (*Prefix, error) {
	var re strings.Builder
	re.WriteString(`^[` + text.Space + `]*`)
	optional := false
	used := map[string]bool{}
	for i := 0; i < len(prefix); i++ {
		if prefix[i] != '%' {
			re.WriteString(regexp.QuoteMeta(prefix[i : i+1]))
			continue
		}
		i++
		padded := false
		for i < len(prefix) && (prefix[i] == '-' || (prefix[i] >= '0' && prefix[i] <= '9')) {
			padded = true
			i++
		}
		if i == len(prefix) {
			return nil, fmt.Errorf("log_line_prefix %q ends inside an escape", prefix)
		}
		switch c := prefix[i]; {
		case c == '%':
			re.WriteString("%")
		case c == 'q':
			// Background processes stop here: the rest of the prefix is present only in sessions
			if !optional {
				optional = true
				re.WriteString("(?:")
			}
		case escapes[c] != "":
			pattern := escapes[c]
			if name := named[c]; name != "" && !used[name] {
				used[name] = true
				pattern = "(?P<" + name + ">" + pattern + ")"
			}
			if padded {
				pattern = " *" + pattern + " *"
			}
			re.WriteString(pattern)
		default:
			return nil, fmt.Errorf("log_line_prefix %q: unknown escape %%%c", prefix, c)
		}
	}
	if optional {
		re.WriteString(")?")
	}
	re.WriteString(`(?P<level>[A-Z0-9]+):  (?P<text>.*)$`)
	compiled, err := regexp.Compile(strings.ReplaceAll(re.String(), `\d`, text.Digit))
	if err != nil {
		return nil, fmt.Errorf("log_line_prefix %q: %w", prefix, err)
	}
	return &Prefix{
		re:   compiled,
		time: compiled.SubexpIndex("time"), pid: compiled.SubexpIndex("pid"),
		user: compiled.SubexpIndex("user"), db: compiled.SubexpIndex("db"), app: compiled.SubexpIndex("app"),
		level: compiled.SubexpIndex("level"), text: compiled.SubexpIndex("text"),
	}, nil
}

// Match reports whether msg is the first line of an entry and returns its parts.
func (p *Prefix) Match(msg string) (Head, bool) {
	m := p.re.FindStringSubmatch(msg)
	if m == nil {
		return Head{}, false
	}
	group := func(i int) string {
		if i < 0 {
			return ""
		}
		return m[i]
	}
	return Head{Time: group(p.time), PID: group(p.pid), User: group(p.user), DB: group(p.db), App: group(p.app), Level: m[p.level], Text: m[p.text]}, true
}
