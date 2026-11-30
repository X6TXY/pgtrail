package pipeline

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/X6TXY/pgtrail/internal/parse"
	"github.com/X6TXY/pgtrail/internal/record"
)

func goldenDir() string {
	if dir := os.Getenv("PGTRAIL_GOLDEN"); dir != "" {
		return dir
	}
	return filepath.Join("..", "..", "testdata", "golden")
}

// plain converts a record to what its JSON decodes to, so it compares with the golden file.
func plain(t *testing.T, r record.Record) map[string]any {
	if r == nil {
		return nil
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestGolden(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(goldenDir(), "pipeline.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name   string
		Lines  []string
		Events []struct {
			Masked *string
			Record map[string]any
		}
		Flush []map[string]any
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	prefix, err := parse.CompilePrefix(parse.DefaultPrefix)
	if err != nil {
		t.Fatal(err)
	}
	failed := 0
	fail := func(format string, args ...any) {
		if failed++; failed <= 20 {
			t.Errorf(format, args...)
		}
	}
	now := time.Now()
	for _, c := range cases {
		p := New(prefix)
		for i, line := range c.Lines {
			want := c.Events[i]
			got := p.Feed(line, now)
			if got.OK != (want.Masked != nil) || (got.OK && got.Line.Msg != *want.Masked) {
				fail("%s, line %d %q\n got %q (kept: %v)\nwant %v", c.Name, i, line, got.Line.Msg, got.OK, want.Masked)
			}
			if record := plain(t, got.Record); !reflect.DeepEqual(record, want.Record) {
				fail("%s, line %d %q\n got %v\nwant %v", c.Name, i, line, record, want.Record)
			}
		}
		rest := p.Idle(now.Add(time.Minute), time.Second)
		if len(rest) != len(c.Flush) {
			fail("%s: %d records left, want %d", c.Name, len(rest), len(c.Flush))
			continue
		}
		for i, r := range rest {
			if record := plain(t, r); !reflect.DeepEqual(record, c.Flush[i]) {
				fail("%s, flush %d\n got %v\nwant %v", c.Name, i, record, c.Flush[i])
			}
		}
	}
	t.Logf("%d cases, %d failures", len(cases), failed)
}

func TestIdle(t *testing.T) {
	prefix, _ := parse.CompilePrefix(parse.DefaultPrefix)
	p := New(prefix)
	start := time.Now()
	p.Feed("2026-11-30T10:00:00Z db-1 postgres[5]: 2026-11-30 10:00:00.000 UTC [5] LOG:  duration: 300 ms  statement: select", start)
	p.Feed("2026-11-30T10:00:00Z db-1 postgres[5]: #0111", start.Add(time.Second))
	if got := p.Idle(start.Add(2*time.Second), 2*time.Second); got != nil {
		t.Fatalf("entry flushed %v after its last line", time.Second)
	}
	got := p.Idle(start.Add(3*time.Second), 2*time.Second)
	if len(got) != 1 || got[0]["sql"] != "select\n\t1" {
		t.Fatalf("got %v", got)
	}
	if p.Idle(start.Add(time.Hour), 0) != nil {
		t.Fatal("entry returned twice")
	}
	p.Feed("2026-11-30T10:00:00Z db-1 cron[5]: secret", start)
	if p.DroppedLines != 1 || p.DroppedChars != 41 {
		t.Fatalf("dropped %d lines, %d chars", p.DroppedLines, p.DroppedChars)
	}
}

// Postgres writes [unknown] for a client that set no application_name: the entry is still an entry.
func TestUnknownApplication(t *testing.T) {
	prefix, _ := parse.CompilePrefix(parse.DefaultPrefix)
	p := New(prefix)
	now := time.Now()
	p.Feed("2026-11-30T10:00:00Z db-1 postgres[5]: 2026-11-30 10:00:00.000 UTC [5] [user=app,db=shop,app=[unknown]] LOG:  duration: 300 ms  statement: select 1", now)
	got := p.Idle(now, 0)
	if len(got) != 1 || got[0]["app"] != "[unknown]" || got[0]["service.name"] != "postgres" || got[0]["sql"] != "select 1" {
		t.Fatalf("got %v", got)
	}
}

func TestLogFile(t *testing.T) {
	prefix, _ := parse.CompilePrefix(parse.DefaultPrefix)
	p := New(prefix)
	now := time.Now()
	long := strings.Repeat("x", 9000)
	lines := []string{
		"\tcontinuation of an entry that started before we did",
		"2026-11-30 15:00:00.123 +05 [42] [user=app,db=shop,app=api] LOG:  duration: 512.3 ms  execute s1: SELECT *",
		"\tFROM orders WHERE note = $1 AND " + long + " = $2",
		"2026-11-30 15:00:00.123 +05 [42] [user=app,db=shop,app=api] DETAIL:  Parameters: $1 = 'Ivan",
		"Petrov', $2 = '7'",
		"2026-11-30 15:00:01.000 +05 [43] LOG:  checkpoint starting: time",
	}
	var records []record.Record
	for _, line := range lines {
		result := p.FeedLog(line, "db-1", now)
		if strings.Contains(result.Line.Msg, "Ivan") || strings.Contains(result.Line.Msg, "Petrov") {
			t.Errorf("data left in %q", result.Line.Msg)
		}
		if result.Record != nil {
			records = append(records, result.Record)
		}
	}
	records = append(records, p.Idle(now, 0)...)
	if len(records) != 2 || p.DroppedLines != 1 {
		t.Fatalf("%d records, %d dropped: %v", len(records), p.DroppedLines, records)
	}
	slow := records[0]
	want := map[string]any{
		"_time": "2026-11-30T10:00:00.123Z", "pid": int64(42), "db.host": "db-1", "service.name": "api",
		"event": "postgres.query.slow", "duration_ms": 512.3, "truncated": false,
		"sql": "SELECT *\n\tFROM orders WHERE note = $1 AND " + long + " = $2",
	}
	for key, value := range want {
		if slow[key] != value {
			t.Errorf("%s = %v, want %v", key, slow[key], value)
		}
	}
	if records[1]["event"] != "postgres.checkpoint" || records[1]["pid"] != int64(43) {
		t.Errorf("got %v", records[1])
	}
}

func TestUnrecognisedPrefix(t *testing.T) {
	// The database has no space at the end of its prefix, the configuration does
	prefix, _ := parse.CompilePrefix(parse.DefaultPrefix)
	p := New(prefix)
	now := time.Now()
	for _, line := range []string{
		"2026-11-30 10:00:00.000 UTC [5] [user=app,db=shop,app=api]LOG:  duration: 300 ms  statement: select 'secret'",
		"\tfrom t",
		"2026-11-30 10:00:00.000 UTC [1] LOG:  checkpoint starting: time",
		"2026-11-30 10:00:00.000 UTC [5] [user=app,db=shop,app=api]DETAIL:  Parameters: $1 = 'secret'",
	} {
		p.FeedLog(line, "db-1", now)
	}
	if p.Unrecognised != 2 || p.UnrecognisedSample != "2026-11-30 10:00:00.000 UTC [5] [user=app,db=shop,app=api]LOG:  " {
		t.Fatalf("%d unrecognised, sample %q", p.Unrecognised, p.UnrecognisedSample)
	}

	p = New(prefix)
	for _, line := range []string{
		"2026-11-30 10:00:00.000 UTC [5] [user=app,db=shop,app=api] LOG:  duration: 300 ms  statement: select",
		"\t1 -- a comment, an ERROR: with one space, a catalog: pg_class",
		"2026-11-30T10:00:00Z db-1 postgres[5]: #011from t",
	} {
		p.FeedLog(line, "db-1", now)
	}
	if p.Unrecognised != 0 {
		t.Fatalf("%d unrecognised in a well-formed log, sample %q", p.Unrecognised, p.UnrecognisedSample)
	}
}
