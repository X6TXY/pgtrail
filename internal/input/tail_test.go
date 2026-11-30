package input

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type tailTest struct {
	t     *testing.T
	dir   string
	lines chan string
}

func startTail(t *testing.T, fromStart bool) *tailTest {
	tt := &tailTest{t: t, dir: t.TempDir(), lines: make(chan string, 100)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() { cancel(); <-done })
	tail := &Tail{Pattern: filepath.Join(tt.dir, "postgresql*.log"), FromStart: fromStart, Poll: 5 * time.Millisecond}
	go func() {
		tail.Run(ctx, func(line string) { tt.lines <- line })
		close(done)
	}()
	return tt
}

func (tt *tailTest) append(name, data string) {
	file, err := os.OpenFile(filepath.Join(tt.dir, name), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		tt.t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.WriteString(data); err != nil {
		tt.t.Fatal(err)
	}
}

func (tt *tailTest) expect(want ...string) {
	tt.t.Helper()
	for _, line := range want {
		select {
		case got := <-tt.lines:
			if got != line {
				tt.t.Fatalf("got %q, want %q", got, line)
			}
		case <-time.After(2 * time.Second):
			tt.t.Fatalf("no line, want %q", line)
		}
	}
}

func (tt *tailTest) expectNothing() {
	tt.t.Helper()
	select {
	case got := <-tt.lines:
		tt.t.Fatalf("unexpected line %q", got)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestTailFollowsAppendsAndRotation(t *testing.T) {
	tt := startTail(t, true)
	tt.append("postgresql-1.log", "one\ntwo\nthr")
	tt.expect("one", "two")
	tt.expectNothing()
	tt.append("postgresql-1.log", "ee\n")
	tt.expect("three")

	// A new file by time: read from its start
	time.Sleep(20 * time.Millisecond)
	tt.append("postgresql-2.log", "four\n")
	tt.expect("four")

	// Renamed away and created again under the same name
	os.Rename(filepath.Join(tt.dir, "postgresql-2.log"), filepath.Join(tt.dir, "old"))
	tt.append("postgresql-2.log", "five\n")
	tt.expect("five")

	// Truncated in place
	if err := os.Truncate(filepath.Join(tt.dir, "postgresql-2.log"), 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	tt.append("postgresql-2.log", "six\n")
	tt.expect("six")
	tt.expectNothing()
}

func TestTailStartsAtTheEnd(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "postgresql.log")
	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lines := make(chan string, 10)
	opened := make(chan string, 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tail := &Tail{Pattern: path, Poll: 5 * time.Millisecond, Opened: func(p string) { opened <- p }}
	go tail.Run(ctx, func(line string) { lines <- line })
	<-opened
	file, _ := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	file.WriteString("new\n")
	file.Close()
	select {
	case got := <-lines:
		if got != "new" {
			t.Fatalf("got %q, want %q", got, "new")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no line")
	}
}
