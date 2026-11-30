// Package record turns an assembled Postgres log entry into the structured record sent to the log backend.
package record

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/X6TXY/pgtrail/internal/fingerprint"
	"github.com/X6TXY/pgtrail/internal/parse"
	"github.com/X6TXY/pgtrail/internal/text"
)

// Record is one log record: field name → string, number or boolean.
type Record map[string]any

const (
	// Log sinks cut a message at about 8 KB: the SQL is incomplete and its fingerprint will not match a span
	truncatedAt = 7900
	maxText     = 4000
)

var (
	// The SQL follows the colon on the same line or, for multi-line statements, starts on the next
	duration  = regexp.MustCompile(`(?s)^duration: ([0-9.]+) ms  (execute|parse|bind|statement)(?: ([^:\n]*))?:[` + text.Space + `]*(.*)$`)
	statement = regexp.MustCompile(`(?s)STATEMENT:  (.*)`)
	keyValues = regexp.MustCompile(`=\([^)]*\)`)
	skipped   = []string{"connection received", "connection authenticated", "connection authorized", "disconnection:"}
)

func hasPrefix(s string, prefixes ...string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// From returns the record for an entry, or nil for entries that are not sent: parameters and connections.
func From(e *parse.Entry) Record {
	level, first := e.Head.Level, e.Head.Text
	if level == "DETAIL" || (level == "LOG" && hasPrefix(first, skipped...)) {
		return nil
	}
	body := strings.Join(e.Lines, "\n")
	service := e.Head.App
	if service == "" || service == "[unknown]" {
		service = "postgres"
	}
	truncated := false
	for _, line := range e.Lines {
		if len(line) >= truncatedAt && text.Len(line) >= truncatedAt {
			truncated = true
		}
	}
	r := Record{
		"_time":        e.Time,
		"source":       "postgres",
		"service.name": service,
		"app":          e.Head.App,
		"user":         e.Head.User,
		"db":           e.Head.DB,
		"pid":          pid(e.PID),
		"db.host":      e.Host,
		"level":        level,
		"truncated":    truncated,
	}
	if level == "LOG" {
		if m := duration.FindStringSubmatch(body); m != nil {
			if ms, err := strconv.ParseFloat(m[1], 64); err == nil {
				sql := text.TrimSpace(text.Unescape(m[4]))
				r.set("Postgres slow query", "postgres.query.slow", "info")
				r["duration_ms"], r["phase"], r["statement_name"] = ms, m[2], m[3]
				r["sql"], r["fingerprint"] = sql, fingerprint.Of(sql)
				return r
			}
		}
	}
	switch level {
	case "ERROR", "FATAL", "PANIC", "WARNING":
		// Key values in the error text: duplicate key … Key (email)=(…)
		r["error.message"] = keyValues.ReplaceAllLiteralString(text.Unescape(first), "=(<masked>)")
		switch {
		case strings.Contains(first, "idle-session timeout") || strings.Contains(first, "idle-in-transaction"):
			r.set("Postgres closed an idle session", "postgres.session.timeout", "info")
		case level == "WARNING":
			r.set("Postgres error", "postgres.error", "warn")
		default:
			r.set("Postgres error", "postgres.error", "error")
		}
		if m := statement.FindStringSubmatch(body); m != nil {
			sql := text.Unescape(m[1])
			r["sql"], r["fingerprint"] = sql, fingerprint.Of(sql)
		}
		return r
	}
	switch {
	case strings.Contains(first, "still waiting for") || (strings.Contains(first, "acquired") && strings.Contains(first, "lock")):
		r.set("Postgres lock wait", "postgres.lock.wait", "warn")
	case hasPrefix(first, "automatic vacuum", "automatic analyze"):
		r.set("Postgres autovacuum", "postgres.autovacuum", "info")
	case hasPrefix(first, "checkpoint", "restartpoint"):
		r.set("Postgres checkpoint", "postgres.checkpoint", "info")
	default:
		r.set("Postgres log", "postgres.log", "info")
	}
	r["text"] = text.Truncate(text.Unescape(body), maxText)
	return r
}

func (r Record) set(msg, event, severity string) {
	r["_msg"], r["event"], r["severity"] = msg, event, severity
}

// pid is a number when the syslog pid is one, so that the backend can filter and sort by it.
func pid(s string) any {
	if s == "" {
		return s
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return s
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return s
	}
	return n
}
