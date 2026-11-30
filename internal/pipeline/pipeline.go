// Package pipeline connects the stages: log line → masked message → assembled entry → record.
package pipeline

import (
	"regexp"
	"strings"
	"time"

	"github.com/X6TXY/pgtrail/internal/mask"
	"github.com/X6TXY/pgtrail/internal/parse"
	"github.com/X6TXY/pgtrail/internal/record"
	"github.com/X6TXY/pgtrail/internal/text"
)

// A severity as Postgres writes it after the prefix. A line that has one but does not match the configured
// log_line_prefix is the start of an entry that was not recognised.
var severity = regexp.MustCompile(`(?:^|[^A-Za-z])(?:LOG|ERROR|FATAL|PANIC|WARNING|NOTICE|INFO|DEBUG[1-5]?|DETAIL|HINT|CONTEXT|STATEMENT):  `)

const maxSample = 120

// Pipeline keeps the state shared by all inputs: a reconnecting sender must not make it forget an open
// parameter value or a half-assembled entry. It is not safe for concurrent use.
type Pipeline struct {
	prefix    *parse.Prefix
	masker    *mask.Masker
	assembler *parse.Assembler

	// The entry that the lines of a log file currently belong to: continuation lines carry no pid
	filePID, fileTime string
	fileEntry         bool

	// Lines that belong to no Postgres entry and their total length: their content is never kept
	DroppedLines, DroppedChars int

	// Unrecognised counts lines that look like the start of an entry but do not match log_line_prefix: the
	// configured prefix differs from the one the database uses. UnrecognisedSample is the prefix of the
	// first such line as the database wrote it, without the message.
	Unrecognised       int
	UnrecognisedSample string
}

func New(prefix *parse.Prefix) *Pipeline {
	return &Pipeline{prefix: prefix, masker: mask.NewMasker(), assembler: parse.NewAssembler(prefix)}
}

// Result of feeding one line.
type Result struct {
	// Line is the message with parameters masked. OK is false when the line was dropped.
	Line parse.Line
	OK   bool
	// Record is the entry this line completed, if it completed one that is to be sent.
	Record record.Record
}

// Feed takes one syslog line, "<time> <host> <program>[<pid>]: <message>", without its line break.
func (p *Pipeline) Feed(raw string, now time.Time) Result {
	raw = strings.ToValidUTF8(raw, "�")
	line, ok := parse.SyslogLine(raw)
	if !ok {
		return p.drop(raw)
	}
	_, head := p.prefix.Match(line.Msg)
	if !head {
		p.suspect(line.Msg)
	}
	return p.process(line, head, now)
}

// FeedLog takes one line of a log file written by Postgres itself (log_destination = stderr).
// The entry's time and pid come from log_line_prefix; host names the database in the records.
func (p *Pipeline) FeedLog(raw, host string, now time.Time) Result {
	raw = strings.ToValidUTF8(raw, "�")
	head, ok := p.prefix.Match(raw)
	if ok {
		at, known := parse.LogTime(head.Time)
		if !known {
			at = now.UTC().Format(time.RFC3339Nano)
		}
		p.filePID, p.fileTime, p.fileEntry = head.PID, at, true
	} else {
		p.suspect(raw)
		if !p.fileEntry {
			// Reading started in the middle of an entry
			return p.drop(raw)
		}
	}
	return p.process(parse.Line{Time: p.fileTime, Host: host, PID: p.filePID, Msg: raw}, ok, now)
}

// suspect notes a line without the configured prefix that nevertheless looks like the start of an entry.
func (p *Pipeline) suspect(msg string) {
	if found := severity.FindStringIndex(msg); found != nil {
		if p.Unrecognised++; p.UnrecognisedSample == "" {
			p.UnrecognisedSample = text.Truncate(msg[:found[1]], maxSample)
		}
	}
}

func (p *Pipeline) drop(raw string) Result {
	p.DroppedLines++
	p.DroppedChars += text.Len(raw)
	return Result{}
}

func (p *Pipeline) process(line parse.Line, head bool, now time.Time) Result {
	if head {
		p.masker.Reset(line.PID)
	}
	line.Msg = p.masker.Message(line.PID, line.Msg)
	result := Result{Line: line, OK: true}
	if done := p.assembler.Add(line, now); done != nil {
		result.Record = record.From(done)
	}
	return result
}

// Idle returns the records of entries whose backend has been silent for the given time.
func (p *Pipeline) Idle(now time.Time, silence time.Duration) []record.Record {
	var records []record.Record
	for _, entry := range p.assembler.Idle(now, silence) {
		if r := record.From(entry); r != nil {
			records = append(records, r)
		}
	}
	return records
}
