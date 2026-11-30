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

// Line is one syslog message from Postgres.
type Line struct {
	Time, Host, PID, Msg string
}

// SyslogLine parses a line in the format "<time> <host> <program>[<pid>]: <message>".
// It reports false for lines that are not from Postgres.
func SyslogLine(line string) (Line, bool) {
	m := syslogLine.FindStringSubmatch(line)
	if m == nil || m[3] != Program || !safeHost.MatchString(m[2]) {
		return Line{}, false
	}
	return Line{Time: m[1], Host: m[2], PID: m[4], Msg: m[5]}, true
}
