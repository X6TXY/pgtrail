# pgtrail

Postgres logs as structured records: no customer data, a fingerprint on every query, ready to join with
application traces.

pgtrail follows the Postgres log file, or receives the log over syslog, and for every log entry sends one
record to your log backend:

- **Bind parameters are masked.** Numbers, UUIDs, booleans, dates and enum constants stay, so a slow query
  can be replayed. Free text and JSON become `'<text:11>'` and `'<json:240>'`, including values that span
  several lines.
- **Multi-line entries are assembled** per backend pid, so a slow query is one record with the whole SQL.
- **Every statement gets a fingerprint** that does not depend on values, whitespace or the length of `IN`
  and `VALUES` lists. The same function applied to the SQL in a database span gives the same key.
- **Entries are classified**: slow query, error, lock wait, autovacuum, checkpoint, idle session timeout.

Status: early. The parsing core is a port of a Python service that has been running in production; the
tests replay its recorded outputs.

## Try it

```sh
go build -o pgtrail ./cmd/pgtrail

printf '%s\n' \
  '2026-11-30T10:00:00Z db-1 postgres[42]: 2026-11-30 10:00:00.123 UTC [42] [user=app,db=shop,app=api] LOG:  duration: 512.3 ms  execute s1: SELECT * FROM orders WHERE id IN ($1, $2)' \
  | ./pgtrail -stdin -stdout
```

To see it with a real database, `examples/` has Postgres, pgtrail and VictoriaLogs in one
`docker compose up`: [examples/README.md](examples/README.md).

## Run

Next to a Postgres that writes its own log file (`logging_collector = on`, `log_destination = stderr`):

```sh
pgtrail -file '/var/log/postgresql/postgresql-*.log' -victorialogs-url http://127.0.0.1:9428 \
        -log-line-prefix '%m [%p] %q[user=%u,db=%d,app=%a] '
```

For a managed database that can only forward its log over syslog:

```sh
pgtrail -listen 127.0.0.1:5140 -victorialogs-url http://127.0.0.1:9428
```

`-log-line-prefix` must be exactly the `log_line_prefix` of the database, trailing space included. If it is
not, entries are not recognised and not sent; pgtrail then prints a warning with the prefix the database
actually writes.

| Flag | Environment | Default | |
|---|---|---|---|
| `-file` | `LOG_FILE` | | log file to follow, or a glob |
| `-from-start` | | | read the current file from its beginning, not its end |
| `-host` | `DB_HOST` | hostname | with `-file`: database host name in the records |
| `-listen` | `LISTEN_HOST`, `LISTEN_PORT` | `127.0.0.1:5140` | without `-file`: TCP address for syslog lines |
| `-log-line-prefix` | `LOG_LINE_PREFIX` | `%m [%p] %q[user=%u,db=%d,app=%a] ` | `log_line_prefix` of the database |
| `-victorialogs-url` | `VICTORIALOGS_URL` | off | VictoriaLogs base URL |
| `-stdin` | | | read lines from standard input and exit |
| `-format` | | `syslog` | with `-stdin`: `syslog` or `log` (lines of a log file) |
| `-stdout` | | | print records as JSON lines |

### Log file

With a glob, pgtrail reads the most recently written match and moves to a newer file when one appears, so
rotation by `log_filename` pattern, by rename and by truncation all work. The glob must match the files of
one Postgres instance. The read position is not saved: after a restart pgtrail continues from the end of
the current file, and entries written while it was down are skipped (`-from-start` re-reads the whole file
instead).

The time of a record comes from `%m` or `%t` in the prefix. Set `log_timezone` to `UTC`, or to a zone that
Postgres prints as an offset (`+05`): abbreviations such as `MSK` do not say what the offset is, and
records then get the time they were read at.

Only the plain text format (`stderr`) is read, not `csvlog` or `jsonlog`.

### Syslog

Input is one line per syslog message: `<rfc3339 time> <host> <program>[<pid>]: <message>`. With rsyslog,
something like this (rsyslog keeps the space before the message in `%msg%`):

```
template(name="pgtrail" type="string" string="%timestamp:::date-rfc3339% %hostname% %programname%[%procid%]:%msg%\n")
action(type="omfwd" target="127.0.0.1" port="5140" protocol="tcp" template="pgtrail")
```

Lines from programs other than `postgres` are dropped and only counted: they are fragments of over-long
messages and carry the same data.

While VictoriaLogs is unreachable, up to 50 000 records are kept in memory and sent when it is back.

## What is not masked

SQL text is sent as Postgres logged it. Values written into the statement itself (`WHERE email = 'a@b.c'`)
are in the record; only bind parameters are masked. Use parameterised queries, or do not send `sql` to a
backend that must not hold such values.

## Development

```sh
go test ./...
```

`testdata/golden` holds inputs and the outputs of the reference implementation; `testdata/gen.py` regenerates
them. On recent macOS with Go older than 1.23, tests that use the network need
`go test -ldflags=-linkmode=external ./...`.

## Not yet

OTLP output, `jsonlog` and `csvlog` files, a saved read position, a disk buffer, metrics from
`pg_stat_statements`, and joining log records with trace spans by fingerprint.
