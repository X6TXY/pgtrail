// Package parse turns the lines of a Postgres log into entries: it reads the syslog envelope, the
// log_line_prefix, and joins the lines of a multi-line entry.
package parse

import (
	"regexp"

	"github.com/X6TXY/pgtrail/internal/text"
)

// Program is the syslog tag of Postgres. Lines from other programs are fragments of over-long messages and
// carry the same data as the messages themselves, so they are dropped.
const Program = "postgres"

var (
	notSpace = `[^` + text.Space + `]`
	// <rfc3339 time> <host> <program>[<pid>]: <message>
	syslogLine = regexp.MustCompile(`^(` + notSpace + `+) (` + notSpace + `+) ([^\[` + text.Space + `]*)\[([^\]]*)\]: (.*)$`)
	safeHost   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
)

// SyslogLimit is where log sinks cut a message, at about 8 KB. An entry with a line this long has
// incomplete SQL, and its fingerprint will not match a span.
const SyslogLimit = 7900

// Line is one line of the Postgres log.
type Line struct {
	Time, Host, PID, Msg string
	// Limit is the length at which the transport cuts a line, 0 if it does not
	Limit int
}

// SyslogLine parses a line in the format "<time> <host> <program>[<pid>]: <message>".
// It reports false for lines that are not from Postgres.
func SyslogLine(line string) (Line, bool) {
	m := syslogLine.FindStringSubmatch(line)
	if m == nil || m[3] != Program || !safeHost.MatchString(m[2]) {
		return Line{}, false
	}
	return Line{Time: m[1], Host: m[2], PID: m[4], Msg: m[5], Limit: SyslogLimit}, true
}
