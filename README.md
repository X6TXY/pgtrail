# pgtrail

Postgres logs as structured records: no customer data, a fingerprint on every query, ready to join with
application traces.

pgtrail receives the Postgres log over syslog and, for every log entry, sends one record to your log backend:

- **Bind parameters are masked.** Numbers, UUIDs, booleans, dates and enum constants stay, so a slow query
  can be replayed. Free text and JSON become `'<text:11>'` and `'<json:240>'`, including values that span
  several syslog messages.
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

## Run

```sh
pgtrail -listen 127.0.0.1:5140 -victorialogs-url http://127.0.0.1:9428 \
        -log-line-prefix '%m [%p] %q[user=%u,db=%d,app=%a] '
```

| Flag | Environment | Default | |
|---|---|---|---|
| `-listen` | `LISTEN_HOST`, `LISTEN_PORT` | `127.0.0.1:5140` | TCP address for syslog lines |
| `-log-line-prefix` | `LOG_LINE_PREFIX` | `%m [%p] %q[user=%u,db=%d,app=%a] ` | `log_line_prefix` of the database |
| `-victorialogs-url` | `VICTORIALOGS_URL` | off | VictoriaLogs base URL |
| `-stdin` | | | read lines from standard input and exit |
| `-stdout` | | | print records as JSON lines |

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

OTLP output, reading `postgresql.log` and `jsonlog` files directly, a disk buffer, metrics from
`pg_stat_statements`, and joining log records with trace spans by fingerprint.
