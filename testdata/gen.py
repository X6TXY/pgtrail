"""
Generates golden test cases from the Python reference implementation (pglogs.py).

    python3 testdata/gen.py <dir containing pglogs.py> [out dir] [fuzz cases]

The Go tests replay the inputs and must produce exactly the recorded outputs. All inputs are synthetic.
To check a much larger random sample without committing it:

    python3 testdata/gen.py <ref dir> /tmp/golden 50000 && PGTRAIL_GOLDEN=/tmp/golden go test ./...
"""
import json
import random
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import pglogs  # noqa: E402

OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).parent / 'golden'
FUZZ = int(sys.argv[3]) if len(sys.argv) > 3 else 400
rnd = random.Random(20261130)

UUID = '550e8400-e29b-41d4-a716-446655440000'
TS = '2026-11-30T10:00:00.123456+00:00'
PGTS = '2026-11-30 10:00:00.123 UTC'
SESSION = '[user=app,db=shop,app=api] '


# ---------- fingerprint ----------

SQL = [
    'SELECT 1',
    'select  1 ;',
    'SELECT * FROM orders WHERE id = $1',
    'select * from orders where id = 42',
    "SELECT * FROM orders WHERE status = 'NEW' AND note = 'it''s'",
    'SELECT * FROM "Order" WHERE "id" IN ($1, $2, $3)',
    'SELECT * FROM "Order" WHERE "id" IN ($1)',
    'select * from t where id in (1,2,3) and x = any(array[$1, $2])',
    'INSERT INTO t (a, b) VALUES ($1, $2), ($3, $4), ($5, $6)',
    'INSERT INTO t (a, b, c) VALUES ($1, $2::jsonb, now()), ($3, $4::jsonb, now()), ($5, $6::jsonb, now())',
    'insert into t values ($1, f(g($2))), ($3, f(g($4)))',
    'SELECT a1, t2.col_3 FROM t2 WHERE x = -5 AND y = 3.14 AND z = 1e10 AND w = 1.5x',
    'select * from t where a is null and b = true and c = FALSE and "null" = 1 and nullable = 2',
    'select /* comment with $1 */ a -- trailing 42\n from t',
    'select /* open comment',
    "select 'multi\nline' , a\n\tfrom\tt",
    'SELECT#012#011a,#012#011b#012FROM t#012WHERE id = $1',
    'select a from t where b = $10 and c = $2::int4 limit 10 offset 20',
    'UPDATE t SET a = a - 1, b = b-1, c = -1 WHERE id = $1;;',
    'select * from заказы where имя = $1 and Ёж = 5',
    "select 'unterminated",
    'select x.1, "a"1, a.5, 5., .5, 1.2.3, 1..2',
    'select ((($1))), (($1, $2)), ( $1 , $2 ), [ 1 , 2 ]',
    'select (a, (b), (c)), (a, (b), (c)), (a, (b), (d))',
    'select (a, ((b))), (a, ((b)))',
    'select * from t where x in (null, true, 3) and y in ((1), (2))',
    'values (1, 2) , (3, 4),(5,6)',
    '',
    ' ; ',
    'SELECT İD, ²x, x² FROM t WHERE a = ١٢ AND b = $١',
    'select 1\x1f+\xa02',
    'select #0401, #037x, #999',
]
TOKENS = [
    'select', 'SELECT', 'from', 'where', 'and', 'in', 'values', 'insert into t', 'update', 'set', 'array',
    'null', 'NULL', 'true', 'FALSE', 'Null', 't1', '"Order"', '"null"', 'col_1', 'x.y', 'a1', '1', '42', '-7',
    '3.14', '1.5x', '1e10', '.5', '$1', '$2', '$10', '?', "'abc'", "'it''s'", "''", "'multi\nline'",
    '(', ')', '(', ')', '(', ')', ',', ',', ',', ' ', '  ', '\n', '\t', '#012', '#011', '#040', '[', ']', ';',
    '::jsonb', 'now()', '=', '-', '--c\n', '/* c */', '/*', '*/', '"', '.', 'заказ', 'Ж', '١٢', '_', '$', 'İ',
    '²', '\x1f', '\xa0', '0', "'",
]
TUPLES = ['($1, $2)', '($1,$2::jsonb, now())', '(a, (b))', '(?)', '( 1 )', '(x)', '(null, true)']


def random_sql() -> str:
    if rnd.random() < 0.2:
        tuple_ = rnd.choice(TUPLES)
        sep = rnd.choice([', ', ',', ' , ', ',\n'])
        return 'insert into t values ' + sep.join([tuple_] * rnd.randint(1, 4)) + rnd.choice(['', ';', ' returning id'])
    return rnd.choice(['', ' ']).join(rnd.choice(TOKENS) for _ in range(rnd.randint(1, 14)))


def fingerprint_cases() -> list[dict]:
    cases = SQL + [random_sql() for _ in range(FUZZ)]
    return [{'sql': s, 'normalized': pglogs.normalize_sql(s), 'fingerprint': pglogs.fingerprint(s)} for s in cases]


# ---------- masking ----------

MASK = [
    [('1', "DETAIL:  Parameters: $1 = '42', $2 = 'Иван Петров', $3 = '{\"a\":1}', $4 = NULL, $5 = 't', "
           f"$6 = '{UUID}', $7 = '2026-11-30 10:00:00+05', $8 = 'ACTIVE', $9 = 'it''s', $10 = '', $11 = '[1,2]', "
           "$12 = '-1.50', $13 = 'f', $14 = '2026-11-30T10:00:00.5Z', $15 = 'active', $16 = '2026-11-30'")],
    [('1', "DETAIL:  parameters: $1 = 'first line"), ('1', 'second line'), ('1', "third' , $2 = 'x y'"),
     ('1', "not masked 'any more'")],
    [('1', "DETAIL:  parameters: $1 = 'cut off"), ('1', "2026-11-30 10:00:01.000 UTC [1] LOG:  it's new"),
     ('1', "plain 'text'")],
    [('1', "DETAIL:  parameters: $1 = 'a"), ('2', "other 'pid'"), ('1', "b''c' tail 'd"), ('1', "e'")],
    [('1', "DETAIL:  parameters: $1 = 'ends with doubled''"), ('1', "' rest")],
    [('1', "no params here 'x'")],
    [('1', "x DETAIL:  Parameters: DETAIL:  Parameters: 'a b'")],
]
MASK_TOKENS = [
    "'", "'", "'", "''", ', ', '$1 = ', 'DETAIL:  parameters: ', 'DETAIL:  Parameters: ', '2026-11-30 10:00:00 ',
    ' ', 'abc', '42', '{', '[1]', 'Ж', 't', 'NULL', 'ACTIVE', '-1.5', UUID, '2026-11-30', '2026-11-30T10:00:00.5Z',
    '\t', 'x_y', 'A_B1', '١٢',
]


def mask_cases() -> list[dict]:
    sequences = [list(s) for s in MASK]
    for _ in range(FUZZ):
        sequences.append([(rnd.choice('12'), ''.join(rnd.choice(MASK_TOKENS) for _ in range(rnd.randint(0, 10))))
                          for _ in range(rnd.randint(1, 5))])
    cases = []
    for sequence in sequences:
        masker = pglogs.Masker()
        cases.append({'messages': [{'pid': pid, 'msg': msg} for pid, msg in sequence],
                      'out': [masker.message(pid, msg) for pid, msg in sequence]})
    return cases


# ---------- whole pipeline ----------

def line(pid: str, msg: str, prog: str = 'postgres', host: str = 'db-1') -> str:
    return f'{TS} {host} {prog}[{pid}]: {msg}'


def head(pid: str, level: str, text: str, session: str = SESSION) -> str:
    return line(pid, f'{PGTS} [{pid}] {session}{level}:  {text}')


SCENARIOS = {
    'slow query with parameters': [
        head('4242', 'LOG', "duration: 512.345 ms  execute s1: SELECT * FROM orders WHERE id = $1 AND status = 'NEW'"),
        head('4242', 'DETAIL', "Parameters: $1 = '42', $2 = 'Иван Петров', $3 = '{\"a\":1}', $4 = NULL"),
        head('4242', 'LOG', 'duration: 1.5 ms  statement: select 1'),
    ],
    'multi-line sql': [
        head('7', 'LOG', 'duration: 300.1 ms  execute <unnamed>:'),
        line('7', '#011SELECT a,#012#011  b'),
        line('7', '#011FROM t WHERE id = $1'),
        head('7', 'LOG', 'duration: 2 ms  parse <unnamed>: select 2'),
        head('7', 'LOG', 'duration: 3 ms  bind s2: select 3'),
        head('7', 'LOG', 'duration: 0.5 ms'),
    ],
    'parameter value split across messages': [
        head('9', 'LOG', 'duration: 250 ms  execute s: update t set note = $1 where id = $2'),
        head('9', 'DETAIL', "parameters: $1 = 'first line"),
        line('9', 'second line with secret'),
        line('9', "end', $2 = '7'"),
        head('9', 'LOG', 'checkpoint starting: time'),
    ],
    'truncated value does not mask the next entry': [
        head('9', 'DETAIL', "parameters: $1 = 'cut off by the sink"),
        head('9', 'LOG', "duration: 400 ms  statement: select 'x'"),
    ],
    'error with statement, detail, context and hint': [
        head('11', 'ERROR', 'duplicate key value violates unique constraint "users_email_key"'),
        head('11', 'DETAIL', 'Key (email)=(a@b.c) already exists.'),
        line('11', 'detail continuation with data'),
        head('11', 'CONTEXT', 'SQL statement "insert"'),
        head('11', 'STATEMENT', 'INSERT INTO users (email) VALUES ($1)'),
        line('11', '#011RETURNING id'),
        head('11', 'HINT', 'Try again.'),
        head('11', 'ERROR', 'null value in column "a" violates not-null constraint Key (a, b)=(1, x) and (c)=(2)'),
    ],
    'session timeouts and warnings': [
        head('12', 'FATAL', 'terminating connection due to idle-session timeout'),
        head('12', 'FATAL', 'terminating connection due to idle-in-transaction timeout'),
        head('12', 'WARNING', 'there is no transaction in progress'),
        head('12', 'PANIC', 'could not write to file'),
    ],
    'locks, autovacuum, checkpoints': [
        head('13', 'LOG', 'process 13 still waiting for ShareLock on transaction 5 after 1000.1 ms'),
        head('13', 'LOG', 'process 13 acquired ShareLock on transaction 5 after 2000.2 ms'),
        head('14', 'LOG', 'automatic vacuum of table "shop.public.orders": index scans: 1', session=''),
        line('14', '#011pages: 0 removed, 10 remain'),
        head('14', 'LOG', 'automatic analyze of table "shop.public.orders"', session=''),
        head('15', 'LOG', 'checkpoint complete: wrote 10 buffers', session=''),
        head('15', 'LOG', 'restartpoint starting: time', session=''),
        head('15', 'LOG', 'acquired something else', session=''),
    ],
    'connections are skipped': [
        head('16', 'LOG', 'connection received: host=10.0.0.1 port=5000', session='[user=,db=,app=] '),
        head('16', 'LOG', 'connection authenticated: identity="app"'),
        head('16', 'LOG', 'connection authorized: user=app database=shop'),
        head('16', 'LOG', 'disconnection: session time: 0:00:01.000'),
        head('16', 'LOG', 'something else', session='[user=app,db=,app=x] '),
        head('16', 'LOG', 'empty app', session='[user=app,db=shop,app=] '),
    ],
    'dropped lines': [
        line('1', 'fragment of a long message with data', prog='rsyslogd'),
        line('1', 'x', host='bad/host'),
        'garbage',
        '',
        line('1', 'continuation without an entry'),
        head('abc', 'LOG', 'non-numeric syslog pid'),
        head('007', 'LOG', 'leading zeros'),
    ],
    'truncated and long entries': [
        head('20', 'LOG', 'duration: 900 ms  statement: select ' + '1, ' * 2700),
        head('20', 'LOG', 'long text ' + 'ж' * 5000),
        head('20', 'LOG', 'short'),
    ],
    'interleaved backends': [
        head('31', 'LOG', 'duration: 201 ms  execute a:'),
        head('32', 'ERROR', 'canceling statement due to statement timeout'),
        line('31', '#011select 31'),
        head('32', 'STATEMENT', 'select pg_sleep($1)'),
        head('33', 'STATEMENT', 'stray statement'),
        head('31', 'NOTICE', 'something'),
        head('32', 'LOG', 'next'),
    ],
}
PIDS = ['1', '2', '3']
TEXTS = [
    'Parameters: ', 'parameters: ', 'connection received: host=1', 'automatic vacuum of table "t"',
    'checkpoint starting: time', 'process 5 still waiting for ShareLock', 'process 5 acquired the lock',
    'duplicate key value Key (email)=(a@b.c) already exists.', 'terminating connection due to idle-session timeout',
    'syntax error at or near "x"',
]
LEVELS = ['LOG', 'LOG', 'LOG', 'ERROR', 'FATAL', 'WARNING', 'STATEMENT', 'DETAIL', 'CONTEXT', 'HINT', 'PANIC', 'NOTICE']


def random_line() -> str:
    pid = rnd.choice(PIDS)
    kind = rnd.random()
    if kind < 0.05:
        return line(pid, 'data', prog=rnd.choice(['rsyslogd', '', 'postgresql']))
    if kind < 0.35:
        body = rnd.choice(['#011', '']) + rnd.choice([random_sql(), ''.join(rnd.choice(MASK_TOKENS) for _ in range(6))])
        return line(pid, body.replace('\n', '#012'))
    level = rnd.choice(LEVELS)
    what = rnd.random()
    if what < 0.4:
        phase = rnd.choice(['execute s1', 'execute <unnamed>', 'statement', 'parse', 'bind a b', 'fetch'])
        text = f'duration: {rnd.choice(["0.5", "250", "1234.567"])} ms  {phase}:{rnd.choice(["", " "])}{random_sql()}'
    elif what < 0.6:
        text = random_sql()
    else:
        text = rnd.choice(TEXTS)
        if 'arameters' in text:
            text += ''.join(rnd.choice(MASK_TOKENS) for _ in range(rnd.randint(0, 8)))
    session = rnd.choice([SESSION, SESSION, '', '[user=,db=,app=] '])
    return head(pid, level, text.replace('\n', '#012'), session=session)


def run(lines: list[str]) -> dict:
    masker, assembler = pglogs.Masker(), pglogs.Assembler()
    events = []
    for raw in lines:
        parsed = pglogs.parse_line(raw, masker)
        if parsed is None:
            events.append({'masked': None, 'record': None})
            continue
        ts, host, pid, msg = parsed
        done = assembler.add(ts, host, pid, msg)
        events.append({'masked': msg, 'record': pglogs.to_record(done) if done is not None else None})
    rest = [pglogs.to_record(e) for e in assembler.idle(time.monotonic() + 100)]
    return {'lines': lines, 'events': events, 'flush': [r for r in rest if r is not None]}


def pipeline_cases() -> list[dict]:
    cases = [{'name': name, **run(lines)} for name, lines in SCENARIOS.items()]
    for i in range(FUZZ):
        cases.append({'name': f'fuzz {i}', **run([random_line() for _ in range(rnd.randint(1, 12))])})
    return cases


OUT.mkdir(parents=True, exist_ok=True)
for name, cases in (('fingerprint', fingerprint_cases()), ('mask', mask_cases()), ('pipeline', pipeline_cases())):
    (OUT / f'{name}.json').write_text(json.dumps(cases, ensure_ascii=True, indent=0) + '\n')
    print(f'{name}: {len(cases)} cases')
