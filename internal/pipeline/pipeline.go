// Package pipeline connects the stages: syslog line → masked message → assembled entry → record.
package pipeline

import (
	"strings"
	"time"

	"github.com/X6TXY/pgtrail/internal/mask"
	"github.com/X6TXY/pgtrail/internal/parse"
	"github.com/X6TXY/pgtrail/internal/record"
	"github.com/X6TXY/pgtrail/internal/text"
)

// Pipeline keeps the state shared by all inputs: a reconnecting sender must not make it forget an open
// parameter value or a half-assembled entry. It is not safe for concurrent use.
type Pipeline struct {
	masker    *mask.Masker
	assembler *parse.Assembler

	// Lines that were not from Postgres and their total length: their content is never kept
	DroppedLines, DroppedChars int
}

func New(prefix *parse.Prefix) *Pipeline {
	return &Pipeline{masker: mask.NewMasker(), assembler: parse.NewAssembler(prefix)}
}

// Result of feeding one line.
type Result struct {
	// Line is the message with parameters masked. OK is false when the line was dropped.
	Line parse.Line
	OK   bool
	// Record is the entry this line completed, if it completed one that is to be sent.
	Record record.Record
}

// Feed takes one syslog line without its line break.
func (p *Pipeline) Feed(raw string, now time.Time) Result {
	raw = strings.ToValidUTF8(raw, "�")
	line, ok := parse.SyslogLine(raw)
	if !ok {
		p.DroppedLines++
		p.DroppedChars += text.Len(raw)
		return Result{}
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
