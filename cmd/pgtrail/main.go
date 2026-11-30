// pgtrail reads the Postgres log — from a file or over syslog — and forwards it as structured records without
// customer data: bind parameters are masked, multi-line entries are assembled, every statement gets a
// fingerprint.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/X6TXY/pgtrail/internal/input"
	"github.com/X6TXY/pgtrail/internal/output"
	"github.com/X6TXY/pgtrail/internal/parse"
	"github.com/X6TXY/pgtrail/internal/pipeline"
	"github.com/X6TXY/pgtrail/internal/record"
)

const (
	// An entry is complete when its backend sent no lines for this long
	entryIdle = 2 * time.Second
	maxLine   = 1 << 20
	// A few such lines can be SQL that mentions a severity; this many are a wrong prefix
	unrecognisedWarning = 5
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
	// host names the database in records read from a log file
	host string
	// prefix is the configured log_line_prefix, for messages
	prefix string
	warned bool
}

func main() {
	hostname, _ := os.Hostname()
	file := flag.String("file", os.Getenv("LOG_FILE"),
		"Postgres log file to follow, or a glob such as '/var/log/postgresql/postgresql-*.log'")
	fromStart := flag.Bool("from-start", false, "with -file: read the current file from its beginning, not from its end")
	host := flag.String("host", env("DB_HOST", hostname), "with -file: name of the database host in the records")
	listen := flag.String("listen", net.JoinHostPort(env("LISTEN_HOST", "127.0.0.1"), env("LISTEN_PORT", "5140")),
		"without -file: TCP address to receive syslog lines on")
	prefixFlag := flag.String("log-line-prefix", env("LOG_LINE_PREFIX", parse.DefaultPrefix),
		"log_line_prefix of the database, as in postgresql.conf")
	vlogsURL := flag.String("victorialogs-url", os.Getenv("VICTORIALOGS_URL"), "VictoriaLogs base URL; empty: do not send")
	fromStdin := flag.Bool("stdin", false, "read lines from standard input and exit at the end")
	format := flag.String("format", "syslog", "with -stdin: syslog (lines as sent over TCP) or log (lines of a Postgres log file)")
	toStdout := flag.Bool("stdout", false, "print records to standard output as JSON lines")
	flag.Parse()
	log.SetFlags(0)

	prefix, err := parse.CompilePrefix(*prefixFlag)
	if err != nil {
		log.Fatal(err)
	}
	if *format != "syslog" && *format != "log" {
		log.Fatalf("unknown -format %q", *format)
	}
	a := &app{pipeline: pipeline.New(prefix), host: *host, prefix: *prefixFlag}
	if *vlogsURL != "" {
		a.vlogs = output.NewVictoriaLogs(*vlogsURL)
	}
	if *toStdout {
		a.stdout = bufio.NewWriter(os.Stdout)
	}
	destination := env("VICTORIALOGS_URL", "off")
	if *vlogsURL != "" {
		destination = *vlogsURL
	}

	if *fromStdin {
		a.read(os.Stdin, *format == "log")
		a.finish()
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *file != "" {
		log.Printf("following %s, victorialogs: %s", *file, destination)
		tail := &input.Tail{Pattern: *file, FromStart: *fromStart, Opened: func(path string) { log.Printf("reading %s", path) }}
		go tail.Run(ctx, func(line string) { a.feed(line, true) })
	} else {
		listener, err := net.Listen("tcp", *listen)
		if err != nil {
			log.Fatal(err)
		}
		defer listener.Close()
		log.Printf("listening on %s, victorialogs: %s", *listen, destination)
		go a.accept(listener)
	}
	a.housekeeping(ctx)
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
			a.read(conn, false)
		}()
	}
}

// read feeds the pipeline line by line. A line longer than maxLine ends the stream.
func (a *app) read(r io.Reader, logFile bool) {
	reader := bufio.NewReaderSize(r, maxLine)
	for {
		line, err := reader.ReadSlice('\n')
		if len(line) > 0 && (err == nil || err == io.EOF) {
			a.feed(strings.TrimRight(string(line), "\n"), logFile)
		}
		if err != nil {
			return
		}
	}
}

func (a *app) feed(line string, logFile bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var result pipeline.Result
	if logFile {
		result = a.pipeline.FeedLog(line, a.host, time.Now())
	} else {
		result = a.pipeline.Feed(line, time.Now())
	}
	if result.Record != nil {
		a.emit(result.Record)
	}
	// Said once as soon as it is certain, then counted in the hourly report
	if !a.warned && a.pipeline.Unrecognised >= unrecognisedWarning {
		a.warned = true
		a.warnPrefix(a.pipeline.Unrecognised, a.pipeline.UnrecognisedSample)
		a.pipeline.Unrecognised = 0
	}
}

func (a *app) warnPrefix(lines int, sample string) {
	log.Printf("WARNING: %d lines start a log entry but do not match -log-line-prefix %q, so their entries are "+
		"not sent. The database writes %q. Set -log-line-prefix to the exact log_line_prefix of the database, "+
		"trailing space included", lines, a.prefix, sample)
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
	unrecognised, sample := a.pipeline.Unrecognised, a.pipeline.UnrecognisedSample
	a.pipeline.Unrecognised = 0
	a.mu.Unlock()
	if unrecognised >= unrecognisedWarning {
		a.warnPrefix(unrecognised, sample)
	}
	if lines > 0 {
		log.Printf("dropped %d lines that belong to no postgres entry, %d chars", lines, chars)
	}
	if a.vlogs != nil {
		if lost := a.vlogs.Lost(); lost > 0 {
			log.Printf("victorialogs buffer full, lost %d records", lost)
		}
	}
}
