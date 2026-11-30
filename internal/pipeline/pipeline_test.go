package pipeline

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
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
