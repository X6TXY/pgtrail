// pgtrail receives Postgres logs over syslog and forwards them as structured records without customer data:
// bind parameters are masked, multi-line entries are assembled, every statement gets a fingerprint.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/X6TXY/pgtrail/internal/output"
	"github.com/X6TXY/pgtrail/internal/parse"
	"github.com/X6TXY/pgtrail/internal/pipeline"
	"github.com/X6TXY/pgtrail/internal/record"
)

const (
	// An entry is complete when its backend sent no lines for this long
	entryIdle = 2 * time.Second
	maxLine   = 1 << 20
)

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

type app struct {
	mu       sync.Mutex
	pipeline *pipeline.Pipeline
	vlogs    *output.VictoriaLogs
	stdout   *bufio.Writer
}

func main() {
	listen := flag.String("listen", net.JoinHostPort(env("LISTEN_HOST", "127.0.0.1"), env("LISTEN_PORT", "5140")),
		"TCP address to receive syslog lines on")
	prefixFlag := flag.String("log-line-prefix", env("LOG_LINE_PREFIX", parse.DefaultPrefix),
		"log_line_prefix of the database, as in postgresql.conf")
	vlogsURL := flag.String("victorialogs-url", os.Getenv("VICTORIALOGS_URL"), "VictoriaLogs base URL; empty: do not send")
	fromStdin := flag.Bool("stdin", false, "read lines from standard input instead of listening, exit at the end")
	toStdout := flag.Bool("stdout", false, "print records to standard output as JSON lines")
	flag.Parse()
	log.SetFlags(0)

	prefix, err := parse.CompilePrefix(*prefixFlag)
	if err != nil {
		log.Fatal(err)
	}
	a := &app{pipeline: pipeline.New(prefix)}
	if *vlogsURL != "" {
		a.vlogs = output.NewVictoriaLogs(*vlogsURL)
	}
	if *toStdout {
		a.stdout = bufio.NewWriter(os.Stdout)
	}

	if *fromStdin {
		a.read(os.Stdin)
		a.finish()
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on %s, victorialogs: %s", *listen, env("VICTORIALOGS_URL", "off"))
	go a.accept(listener)
	a.housekeeping(ctx)
	listener.Close()
	a.finish()
}

func (a *app) accept(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("accept failed: %v", err)
			time.Sleep(time.Second)
			continue
		}
		go func() {
			defer conn.Close()
			a.read(conn)
		}()
	}
}

// read feeds the pipeline line by line. A line longer than maxLine ends the stream.
func (a *app) read(r io.Reader) {
	reader := bufio.NewReaderSize(r, maxLine)
	for {
		line, err := reader.ReadSlice('\n')
		if len(line) > 0 && (err == nil || err == io.EOF) {
			a.feed(strings.TrimRight(string(line), "\n"))
		}
		if err != nil {
			return
		}
	}
}

func (a *app) feed(line string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r := a.pipeline.Feed(line, time.Now()).Record; r != nil {
		a.emit(r)
	}
}

// emit needs a.mu.
func (a *app) emit(records ...record.Record) {
	for _, r := range records {
		if a.vlogs != nil {
			a.vlogs.Add(r)
		}
	}
	if a.stdout != nil {
		output.Encode(a.stdout, records)
	}
}

func (a *app) flush(silence time.Duration) {
	a.mu.Lock()
	a.emit(a.pipeline.Idle(time.Now(), silence)...)
	if a.stdout != nil {
		a.stdout.Flush()
	}
	a.mu.Unlock()
	if a.vlogs != nil {
		if err := a.vlogs.Flush(); err != nil {
			log.Print(err)
		}
	}
}

func (a *app) housekeeping(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	report := time.NewTicker(time.Hour)
	defer report.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			a.flush(entryIdle)
		case <-report.C:
			a.report()
		}
	}
}

// finish sends what is still being assembled: no more lines will come.
func (a *app) finish() {
	a.flush(0)
	a.report()
}

func (a *app) report() {
	a.mu.Lock()
	lines, chars := a.pipeline.DroppedLines, a.pipeline.DroppedChars
	a.pipeline.DroppedLines, a.pipeline.DroppedChars = 0, 0
	a.mu.Unlock()
	if lines > 0 {
		log.Print(fmt.Sprintf("dropped %d non-postgres lines, %d chars", lines, chars))
	}
	if a.vlogs != nil {
		if lost := a.vlogs.Lost(); lost > 0 {
			log.Printf("victorialogs buffer full, lost %d records", lost)
		}
	}
}
