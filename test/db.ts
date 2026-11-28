// Test database: PGLEASH_TEST_URL (a superuser URL) when set, otherwise an embedded Postgres
// with TLS turned on when openssl is available. Creates a fresh "app" database with sample data.
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdtempSync, rmSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pg from 'pg';

export interface TestDatabase {
  /** URL of the "app" database, with sslmode=disable unless the URL says otherwise. */
  appUrl: string;
  sslAvailable: boolean;
  tmp: string;
  admin<T = any>(sql: string): Promise<T[]>;
  stop(): Promise<void>;
}

function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const srv = net.createServer().listen(0, '127.0.0.1', () => {
      const { port } = srv.address() as net.AddressInfo;
      srv.close(() => resolve(port));
    });
  });
}

function makeCert(tmp: string): string[] {
  try {
    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost',
      '-keyout', join(tmp, 'server.key'), '-out', join(tmp, 'server.crt'),
    ], { stdio: 'ignore' });
    chmodSync(join(tmp, 'server.key'), 0o600); // Postgres refuses a key others can read
    return ['-c', 'ssl=on', '-c', `ssl_cert_file=${join(tmp, 'server.crt')}`, '-c', `ssl_key_file=${join(tmp, 'server.key')}`];
  } catch {
    return [];
  }
}

export async function startDatabase(): Promise<TestDatabase> {
  const tmp = mkdtempSync(join(tmpdir(), 'pgleash-test-'));
  let adminUrl: string;
  let sslAvailable = false;
  let stopEmbedded = async () => {};
  if (process.env.PGLEASH_TEST_URL) {
    adminUrl = process.env.PGLEASH_TEST_URL;
  } else {
    const { default: EmbeddedPostgres } = await import('embedded-postgres');
    const port = await freePort();
    const flags = makeCert(tmp);
    sslAvailable = flags.length > 0;
    const db = new EmbeddedPostgres({
      databaseDir: join(tmp, 'data'),
      port,
      user: 'postgres',
      password: 'postgres-pw',
      authMethod: 'scram-sha-256',
      persistent: false,
      postgresFlags: flags,
      onLog: () => {},
    });
    await db.initialise();
    await db.start();
    stopEmbedded = () => db.stop();
    adminUrl = `postgres://postgres:postgres-pw@127.0.0.1:${port}/postgres`;
  }

  const root = new pg.Client({ connectionString: adminUrl });
  await root.connect();
  await root.query('DROP DATABASE IF EXISTS app');
  await root.query('CREATE DATABASE app');
  await root.end();

  const base = adminUrl.replace(/\/[^/?]*(\?|$)/, '/app$1');
  const appUrl = base.includes('sslmode=') ? base : `${base}${base.includes('?') ? '&' : '?'}sslmode=disable`;
  const admin = async <T = any>(sql: string): Promise<T[]> => {
    const client = new pg.Client({ connectionString: base.replace(/\?.*$/, '') });
    await client.connect();
    try {
      return (await client.query(sql)).rows;
    } finally {
      await client.end();
    }
  };

  await admin(`
    CREATE TABLE users (id serial PRIMARY KEY, name text NOT NULL, email text, password_hash text);
    CREATE TABLE orders (id serial PRIMARY KEY, user_id int REFERENCES users(id), total numeric NOT NULL);
    CREATE TABLE api_tokens (id serial PRIMARY KEY, token text);
    INSERT INTO users (name, email, password_hash) VALUES ('ana', 'ana@example.com', 'x1'), ('bo', 'bo@example.com', 'x2'), ('cy', 'cy@example.com', 'x3');
    INSERT INTO orders (user_id, total) SELECT 1 + (g % 3), g FROM generate_series(1, 30) g;
    INSERT INTO api_tokens (token) VALUES ('secret');
  `);

  return {
    appUrl,
    sslAvailable,
    tmp,
    admin,
    stop: async () => {
      await stopEmbedded();
      rmSync(tmp, { recursive: true, force: true });
    },
  };
}
