// The command line: `check`, `serve` and `mcp`, run as real child processes.
import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import pg from 'pg';
import { startDatabase, type TestDatabase } from './db.ts';

const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const cleanEnv = { ...process.env, PGLEASH_UPSTREAM: '', PGLEASH_TOKEN: '', DATABASE_URL: '' };

function cli(args: string[], input?: string) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', input, env: cleanEnv });
}

describe('pgleash check', () => {
  it('passes a read and exits 0', () => {
    const r = cli(['check', 'SELECT * FROM users WHERE id = 1']);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /^allowed/);
  });

  it('blocks a DROP and exits 1', () => {
    const r = cli(['check', 'DROP TABLE users']);
    assert.equal(r.status, 1);
    assert.match(r.stdout, /blocked \[statement-type\]: DROP is not allowed in read-only mode/);
  });

  it('reads stdin, applies flags and prints JSON', () => {
    const r = cli(['check', '--mode', 'guarded-write', '--json'], 'DELETE FROM users');
    assert.equal(r.status, 1);
    assert.equal(JSON.parse(r.stdout).rule, 'unbounded-write');
  });

  it('explains a missing upstream', () => {
    const r = cli(['--port', '0']);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /no upstream database/);
  });

  it('prints help', () => {
    const r = cli(['--help']);
    assert.equal(r.status, 0);
    assert.match(r.stdout, /Usage/);
  });
});

describe('with a database', () => {
  let db: TestDatabase;
  before(async () => {
    db = await startDatabase();
  }, { timeout: 120_000 });
  after(() => db.stop());

  describe('pgleash serve', () => {
    let child: ChildProcess;
    let port = 0;
    before(async () => {
      child = spawn(process.execPath, [CLI, '--port', '0', '--token', 'cli-token', '--deny-table', 'api_tokens'], {
        env: { ...cleanEnv, PGLEASH_UPSTREAM: db.appUrl },
      });
      let banner = '';
      await new Promise<void>((resolve, reject) => {
        child.stderr!.on('data', (chunk: Buffer) => {
          banner += chunk.toString();
          const m = /listening: 127\.0\.0\.1:(\d+)/.exec(banner);
          if (m && banner.includes('connection string')) {
            port = Number(m[1]);
            resolve();
          }
        });
        child.once('exit', (code) => reject(new Error(`pgleash exited with ${code}: ${banner}`)));
      });
      assert.match(banner, /postgres:\/\/agent:cli-token@127\.0\.0\.1:\d+\/app/);
      assert.doesNotMatch(banner, /postgres-pw/, 'the upstream password must not be printed');
    });
    after(() => {
      child.kill('SIGTERM');
    });

    it('proxies reads and blocks the denied table', async () => {
      const client = new pg.Client({ host: '127.0.0.1', port, user: 'agent', password: 'cli-token', database: 'app' });
      await client.connect();
      assert.equal((await client.query('SELECT count(*)::int AS n FROM users')).rows[0].n, 3);
      await assert.rejects(client.query('SELECT * FROM api_tokens'), /off limits/);
      await client.end();
    });
  });

  describe('pgleash mcp', () => {
    let mcp: Client;
    before(async () => {
      mcp = new Client({ name: 'pgleash-test', version: '0.0.0' });
      await mcp.connect(
        new StdioClientTransport({
          command: process.execPath,
          args: [CLI, 'mcp', '--deny-column', 'email', '--max-rows', '5'],
          env: { ...cleanEnv, PGLEASH_UPSTREAM: db.appUrl } as Record<string, string>,
          stderr: 'ignore',
        }),
      );
    });
    after(() => mcp.close());

    const call = async (name: string, args: Record<string, unknown> = {}) => {
      const res = (await mcp.callTool({ name, arguments: args })) as { isError?: boolean; content: { text: string }[] };
      return { isError: res.isError ?? false, text: res.content.map((c) => c.text).join('\n') };
    };

    it('offers query, list_tables and describe_table', async () => {
      const { tools } = await mcp.listTools();
      assert.deepEqual(tools.map((t) => t.name).sort(), ['describe_table', 'list_tables', 'query']);
      assert.equal(tools.find((t) => t.name === 'query')?.annotations?.readOnlyHint, true);
    });

    it('runs a read with params', async () => {
      const r = await call('query', { sql: 'SELECT name FROM users WHERE id = $1', params: [1] });
      assert.equal(r.isError, false, r.text);
      assert.deepEqual(JSON.parse(r.text).rows, [{ name: 'ana' }]);
    });

    it('returns the reason when a query is blocked', async () => {
      const del = await call('query', { sql: 'DELETE FROM users WHERE id = 1' });
      assert.equal(del.isError, true);
      assert.match(del.text, /pgleash blocked this query: DELETE is not allowed/);
      const email = await call('query', { sql: 'SELECT email FROM users' });
      assert.equal(email.isError, true);
      assert.match(email.text, /email/);
    });

    it('caps rows and passes the notice along', async () => {
      const r = JSON.parse((await call('query', { sql: 'SELECT g FROM generate_series(1, 50) g' })).text);
      assert.equal(r.rows.length, 5);
      assert.match(r.notices[0], /truncated to 5 rows/);
    });

    it('lists and describes tables', async () => {
      const tables = JSON.parse((await call('list_tables')).text).rows.map((r: { table_name: string }) => r.table_name);
      assert.ok(tables.includes('users'));
      const cols = JSON.parse((await call('describe_table', { table: 'orders' })).text).rows.map((r: { column_name: string }) => r.column_name);
      assert.deepEqual(cols, ['id', 'user_id', 'total']);
    });
  });
});
