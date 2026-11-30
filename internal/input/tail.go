// Package input reads log lines from where Postgres writes them.
package input

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"time"
)

// A line is given out unfinished once it is this long, so that memory stays bounded
const maxLine = 16 << 20

// Tail follows the log file of one Postgres instance through rotation.
type Tail struct {
	// Pattern is a file name or a glob (postgresql-*.log). The most recently written match is read; when a
	// newer one appears, reading moves to it once the current file is exhausted.
	Pattern string
	// FromStart reads the file found at startup from its beginning instead of from its end
	FromStart bool
	Poll      time.Duration
	// Opened is called with the name of each file that reading moves to
	Opened func(path string)

	file    *os.File
	info    os.FileInfo
	offset  int64
	partial []byte
	started bool
}

// Run calls emit for every complete line, without its line break, until ctx is done.
func (t *Tail) Run(ctx context.Context, emit func(line string)) {
	if t.Poll == 0 {
		t.Poll = 500 * time.Millisecond
	}
	defer t.close()
	buf := make([]byte, 64<<10)
	for ctx.Err() == nil {
		if t.step(buf, emit) {
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(t.Poll):
		}
	}
}

// step reads once. It reports false when there is nothing to do until the files change.
func (t *Tail) step(buf []byte, emit func(string)) bool {
	if t.file == nil {
		return t.open()
	}
	n, err := t.file.Read(buf)
	if n > 0 {
		t.offset += int64(n)
		t.split(buf[:n], emit)
		return true
	}
	if err != nil && err != io.EOF {
		t.close()
		return false
	}
	if info, err := t.file.Stat(); err == nil && info.Size() < t.offset {
		// Truncated in place: start over
		t.file.Seek(0, io.SeekStart)
		t.offset, t.partial = 0, nil
		return true
	}
	if path := t.newest(); path != "" {
		if info, err := os.Stat(path); err == nil && !os.SameFile(info, t.info) {
			// Rotated. The last line of the old file has no line break only if Postgres died mid-write
			if len(t.partial) > 0 {
				emit(string(t.partial))
			}
			t.close()
			return true
		}
	}
	return false
}

func (t *Tail) open() bool {
	path := t.newest()
	if path == "" {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return false
	}
	t.file, t.info, t.offset, t.partial = file, info, 0, nil
	// Only the file found at startup may be skipped: one that appears later is new in full
	if !t.started && !t.FromStart {
		t.offset, _ = file.Seek(0, io.SeekEnd)
	}
	t.started = true
	if t.Opened != nil {
		t.Opened(path)
	}
	return true
}

func (t *Tail) close() {
	if t.file != nil {
		t.file.Close()
		t.file = nil
	}
	t.partial = nil
}

// newest returns the most recently written file matching the pattern.
func (t *Tail) newest() string {
	matches, _ := filepath.Glob(t.Pattern)
	best, bestTime := "", time.Time{}
	for _, path := range matches {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}
		if best == "" || !info.ModTime().Before(bestTime) {
			best, bestTime = path, info.ModTime()
		}
	}
	return best
}

func (t *Tail) split(data []byte, emit func(string)) {
	for {
		end := bytes.IndexByte(data, '\n')
		if end < 0 {
			break
		}
		if len(t.partial) > 0 {
			emit(string(append(t.partial, data[:end]...)))
			t.partial = t.partial[:0]
		} else {
			emit(string(data[:end]))
		}
		data = data[end+1:]
	}
	t.partial = append(t.partial, data...)
	if len(t.partial) > maxLine {
		emit(string(t.partial))
		t.partial = t.partial[:0]
	}
}
