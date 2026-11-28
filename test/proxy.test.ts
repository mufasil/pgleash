// End-to-end tests: a real Postgres, pgleash in front of it, and node-postgres as the "agent".
import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import pg from 'pg';
import { AuditLog } from '../src/audit.ts';
import { startProxy, type ProxyOptions, type RunningProxy } from '../src/proxy.ts';
import { startDatabase, type TestDatabase } from './db.ts';

const TOKEN = 'agent-token-123';
let db: TestDatabase;
let appUrl: string;
const running: RunningProxy[] = [];

async function proxy(overrides: Partial<ProxyOptions> = {}): Promise<RunningProxy> {
  const p = await startProxy({
    upstream: appUrl,
    port: 0,
    token: TOKEN,
    policy: { mode: 'read-only' },
    ...overrides,
  });
  running.push(p);
  return p;
}

async function connect(p: RunningProxy, extra: Partial<pg.ClientConfig> = {}): Promise<pg.Client> {
  const client = new pg.Client({ host: p.host, port: p.port, user: 'agent', password: TOKEN, database: 'app', ...extra });
  await client.connect();
  return client;
}

const admin = <T = any>(sql: string): Promise<T[]> => db.admin<T>(sql);

async function rejects(promise: Promise<unknown>, code: string, message?: RegExp): Promise<any> {
  try {
    await promise;
  } catch (err: any) {
    assert.equal(err.code, code, `expected ${code}, got ${err.code}: ${err.message}`);
    if (message) assert.match(err.message, message);
    return err;
  }
  assert.fail(`expected an error with code ${code}`);
}

before(async () => {
  db = await startDatabase();
  appUrl = db.appUrl;
}, { timeout: 120_000 });

after(async () => {
  for (const p of running) await p.close();
  await db.stop();
});

describe('connecting', () => {
  it('lets the agent in with the token and keeps the real password from it', async () => {
    const p = await proxy();
    const client = await connect(p);
    const { rows } = await client.query('SELECT current_user AS u, 1 + 1 AS two');
    assert.equal(rows[0].two, 2);
    assert.equal(rows[0].u, 'postgres'); // the upstream role, not "agent"
    await client.end();
  });

  it('refuses a wrong token', async () => {
    const p = await proxy();
    await rejects(connect(p, { password: 'nope' }), '28P01');
  });

  it('ignores startup options that would turn read-only off', async () => {
    const p = await proxy();
    const client = await connect(p, { options: '-c default_transaction_read_only=off' });
    const { rows } = await client.query('SHOW default_transaction_read_only');
    assert.equal(rows[0].default_transaction_read_only, 'on');
    await client.end();
  });
});

describe('read-only mode', () => {
  let client: pg.Client;
  before(async () => {
    client = await connect(await proxy());
  });
  after(() => client.end());

  it('runs plain and parameterised reads', async () => {
    assert.equal((await client.query('SELECT count(*)::int AS n FROM orders')).rows[0].n, 30);
    const { rows } = await client.query('SELECT name FROM users WHERE id = $1', [2]);
    assert.deepEqual(rows, [{ name: 'bo' }]);
  });

  it('blocks a DELETE and leaves the data alone', async () => {
    const err = await rejects(client.query('DELETE FROM orders WHERE id > 0'), '42501', /pgleash blocked this query: DELETE is not allowed/);
    assert.ok(err.hint);
    assert.equal((await admin('SELECT count(*)::int AS n FROM orders'))[0].n, 30);
  });

  it('blocks the multi-statement COMMIT trick', async () => {
    await rejects(client.query('SELECT 1; COMMIT; DROP TABLE orders'), '42501', /one statement at a time/);
    assert.equal((await admin("SELECT to_regclass('orders') IS NOT NULL AS ok"))[0].ok, true);
  });

  it('blocks writes sent through the extended protocol, including named statements', async () => {
    await rejects(client.query('DELETE FROM orders WHERE id = $1', [1]), '42501');
    await rejects(client.query({ name: 'wipe', text: 'UPDATE users SET name = $1 WHERE id = $2', values: ['x', 1] }), '42501');
    assert.equal((await client.query('SELECT 1 AS ok')).rows[0].ok, 1);
  });

  it('keeps transaction semantics: a blocked statement aborts the transaction', async () => {
    await client.query('BEGIN');
    await client.query('SELECT 1');
    await rejects(client.query('INSERT INTO api_tokens (token) VALUES ($1)', ['x']), '42501');
    await rejects(client.query('SELECT 1'), '25P02');
    await client.query('ROLLBACK');
    assert.equal((await client.query('SELECT 2 AS two')).rows[0].two, 2);
  });

  it('blocks attempts to switch the session to read-write', async () => {
    await rejects(client.query("SELECT set_config('default_transaction_read_only', 'off', false)"), '42501');
    await rejects(client.query('SET default_transaction_read_only = off'), '42501');
    await rejects(client.query('BEGIN READ WRITE'), '42501');
    await rejects(client.query('RESET ALL'), '42501');
    assert.equal((await client.query('SHOW default_transaction_read_only')).rows[0].default_transaction_read_only, 'on');
  });

  it('has the database itself refuse writes hidden inside functions', async () => {
    // A write that the parser can't see still fails, because the session is read-only.
    await admin(`CREATE OR REPLACE FUNCTION wipe_tokens() RETURNS int LANGUAGE sql AS 'DELETE FROM api_tokens RETURNING 1'`);
    await rejects(client.query('SELECT wipe_tokens()'), '25006');
    assert.equal((await admin('SELECT count(*)::int AS n FROM api_tokens'))[0].n, 1);
  });
});

describe('limits', () => {
  it('caps the rows returned and says so', async () => {
    const client = await connect(await proxy({ maxRows: 50 }));
    const notices: string[] = [];
    client.on('notice', (n) => notices.push(n.message ?? ''));
    const res = await client.query('SELECT g FROM generate_series(1, 500) g');
    assert.equal(res.rows.length, 50);
    assert.equal(res.rowCount, 50);
    assert.match(notices.join('\n'), /truncated to 50 rows \(the query returned 500\)/);
    const small = await client.query('SELECT g FROM generate_series(1, 10) g');
    assert.equal(small.rows.length, 10);
    await client.end();
  });

  it('applies a statement timeout', async () => {
    const client = await connect(await proxy({ statementTimeoutMs: 300 }));
    await rejects(client.query('SELECT count(*) FROM generate_series(1, 500000000)'), '57014');
    await client.end();
  });
});

describe('off-limits tables and columns', () => {
  let client: pg.Client;
  before(async () => {
    const p = await proxy({ policy: { mode: 'read-only', denyTables: ['api_tokens'], denyColumns: ['email', 'password_hash'] } });
    client = await connect(p);
  });
  after(() => client.end());

  it('blocks the table', async () => {
    await rejects(client.query('SELECT * FROM api_tokens'), '42501', /api_tokens/);
  });

  it('blocks the columns by name and through SELECT *', async () => {
    await rejects(client.query('SELECT email FROM users'), '42501', /email/);
    await rejects(client.query('SELECT * FROM users'), '42501', /SELECT \*/);
    await rejects(client.query('SELECT row_to_json(u) FROM users u'), '42501');
    const { rows } = await client.query('SELECT id, name FROM users ORDER BY id');
    assert.deepEqual(rows[0], { id: 1, name: 'ana' });
    assert.equal((await client.query('SELECT * FROM orders LIMIT 1')).rows.length, 1);
  });

  it('nulls any result column with an off-limits name that slips through', async () => {
    const { rows } = await client.query(`SELECT 1 AS id, 'leak@example.com' AS email`);
    assert.deepEqual(rows[0], { id: 1, email: null });
  });
});

describe('guarded-write mode', () => {
  let client: pg.Client;
  before(async () => {
    client = await connect(await proxy({ policy: { mode: 'guarded-write' } }));
  });
  after(() => client.end());

  it('allows targeted writes', async () => {
    await client.query('INSERT INTO orders (user_id, total) VALUES ($1, $2)', [1, 99]);
    const res = await client.query('UPDATE orders SET total = 100 WHERE total = 99');
    assert.equal(res.rowCount, 1);
    await client.query('DELETE FROM orders WHERE total = 100');
  });

  it('blocks writes with no WHERE, and DDL', async () => {
    await rejects(client.query('UPDATE users SET name = $1', ['oops']), '42501', /WHERE/);
    await rejects(client.query('DELETE FROM orders'), '42501', /WHERE/);
    await rejects(client.query('DROP TABLE orders'), '42501', /DROP/);
    await rejects(client.query('TRUNCATE orders'), '42501', /TRUNCATE/);
    assert.equal((await admin('SELECT count(*)::int AS n FROM orders'))[0].n, 30);
  });
});

describe('audit log', () => {
  it('records allowed and blocked queries', async () => {
    const path = join(db.tmp, 'audit.jsonl');
    const audit = new AuditLog(path);
    const client = await connect(await proxy({ audit }));
    await client.query('SELECT 1');
    await client.query('DROP TABLE users').catch(() => {});
    await client.end();
    await audit.close();
    const lines = readFileSync(path, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.ok(lines.some((l) => l.sql === 'SELECT 1' && l.allowed === true));
    assert.ok(lines.some((l) => l.sql === 'DROP TABLE users' && l.allowed === false && l.rule === 'statement-type'));
  });
});

describe('TLS to the database', () => {
  it('connects with sslmode=require', async (t) => {
    if (!db.sslAvailable) return t.skip('no TLS on the test database');
    const client = await connect(await proxy({ upstream: appUrl.replace('sslmode=disable', 'sslmode=require') }));
    const { rows } = await client.query('SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()');
    assert.equal(rows[0].ssl, true);
    await client.end();
  });
});
