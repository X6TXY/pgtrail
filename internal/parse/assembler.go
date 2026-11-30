package parse

import (
	"sort"
	"time"
)

// Entry is one Postgres log entry: its first line and the lines that continue it.
type Entry struct {
	Time, Host, PID string
	Head            Head
	Lines           []string
	// Limit is the length at which the transport cuts a line, 0 if it does not
	Limit int

	updated time.Time
	// Continuations of an error's DETAIL and CONTEXT are not kept: they can hold key values
	muted bool
	seq   uint64
}

// Assembler joins the lines of one entry by backend pid. A line with a prefix starts a new entry, lines
// without one continue the entry of the same pid (multi-line SQL).
type Assembler struct {
	prefix  *Prefix
	pending map[string]*Entry
	seq     uint64
}

func NewAssembler(prefix *Prefix) *Assembler {
	return &Assembler{prefix: prefix, pending: map[string]*Entry{}}
}

func isErrorLevel(level string) bool {
	return level == "ERROR" || level == "FATAL" || level == "PANIC" || level == "WARNING"
}

// Add takes the next line and returns the previous entry of the same pid if this line started a new one.
func (a *Assembler) Add(line Line, now time.Time) *Entry {
	entry := a.pending[line.PID]
	head, ok := a.prefix.Match(line.Msg)
	if !ok {
		if entry != nil && !entry.muted {
			entry.Lines = append(entry.Lines, line.Msg)
			entry.updated = now
		}
		return nil
	}
	// STATEMENT, DETAIL, CONTEXT and HINT of an error belong to the error, they are not entries of their own
	if entry != nil && isErrorLevel(entry.Head.Level) {
		switch head.Level {
		case "STATEMENT":
			entry.muted = false
			entry.Lines = append(entry.Lines, "STATEMENT:  "+head.Text)
			entry.updated = now
			return nil
		case "DETAIL", "CONTEXT", "HINT":
			entry.muted = true
			entry.updated = now
			return nil
		}
	}
	a.seq++
	a.pending[line.PID] = &Entry{
		Time: line.Time, Host: line.Host, PID: line.PID, Head: head,
		Lines: []string{head.Text}, Limit: line.Limit, updated: now, seq: a.seq,
	}
	return entry
}

// Idle removes and returns the entries that got no lines for the given time, oldest first.
// An entry is complete when its backend has been silent for a while: Postgres does not mark the last line.
func (a *Assembler) Idle(now time.Time, silence time.Duration) []*Entry {
	var done []*Entry
	for pid, entry := range a.pending {
		if now.Sub(entry.updated) >= silence {
			done = append(done, entry)
			delete(a.pending, pid)
		}
	}
	sort.Slice(done, func(i, j int) bool { return done[i].seq < done[j].seq })
	return done
}
