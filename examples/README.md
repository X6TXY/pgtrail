# Demo: Postgres → pgtrail → VictoriaLogs

```sh
docker compose up -d --build
docker compose exec -T postgres psql -U postgres < demo.sql
```

`demo.sql` runs a slow query with bind parameters, a slow multi-line query and a statement that fails on
a unique constraint. A few seconds later the records are in VictoriaLogs:

```sh
curl -s http://127.0.0.1:9428/select/logsql/query -d 'query=event:postgres.query.slow OR event:postgres.error'
```

or in the UI at <http://127.0.0.1:9428/select/vmui> with the query `source:postgres`.

What to look at:

- The Postgres log itself has the parameters of the slow query in clear text:
  `docker compose exec postgres sh -c 'grep Parameters /logs/*.log'`. The records do not: parameter lines
  are not sent at all.
- `sql` of the multi-line query is one field, and `fingerprint` stays the same when you change the numbers
  in `demo.sql` and run it again.
- `error.message` of the failed insert has no key value, and the `DETAIL` line with it is not sent.

Postgres logs everything slower than 100 ms here (`log_min_duration_statement`), lock waits, checkpoints
and autovacuum. Stop and remove everything, data included, with `docker compose down -v`.
