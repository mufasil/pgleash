#!/usr/bin/env node
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { AuditLog } from './audit.ts';
import { parseInvocation, policyOf, type Config } from './config.ts';
import { checkSql, initPolicy } from './policy.ts';
import { startProxy } from './proxy.ts';
import { parseUpstreamUrl } from './upstream.ts';

const VERSION: string = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

const HELP = `pgleash ${VERSION}: a Postgres proxy that keeps AI agents on a leash

Usage
  pgleash [serve] [options]        Start the proxy and print the URL to give your agent
  pgleash check [options] [sql]    Check one query against the policy (reads stdin if no sql)
  pgleash mcp [options]            Run as an MCP server over stdio

Options
  --upstream <url>         The real database (default: $PGLEASH_UPSTREAM, then $DATABASE_URL)
  --host <host>            Listen address (default 127.0.0.1)
  --port <port>            Listen port (default 6433)
  --token <token>          Password the agent must send (default: $PGLEASH_TOKEN, or a random one)
  --mode <mode>            read-only (default) or guarded-write
  --max-rows <n>           Rows per result before the rest are dropped (default 1000, 0 = no cap)
  --statement-timeout <t>  Per-statement limit, e.g. 10s or 500ms (default 10s)
  --deny-table <name>      Table the agent may not touch; repeat for more ("secrets", "billing.cards")
  --deny-column <name>     Column the agent may not read; repeat for more ("email", "password_hash")
  --deny-function <name>   Extra function to block; a trailing * matches a prefix
  --allow-setting <name>   Extra setting the agent may change with SET
  --allow-multi-statement  Allow several statements in one query string
  --audit <file>           Append one JSON line per query to this file
  --config <file>          JSON config file (default ./pgleash.json if it exists)
  --json                   check: print the decision as JSON
  -h, --help               Show this help
  -v, --version            Show the version

Examples
  PGLEASH_UPSTREAM=postgres://readonly:pw@db.internal:5432/app?sslmode=require pgleash
  pgleash check "DELETE FROM users"
  claude mcp add pgleash -e PGLEASH_UPSTREAM=postgres://... -- npx -y pgleash mcp
`;

function fail(message: string): never {
  process.stderr.write(`pgleash: ${message}\n`);
  process.exit(2);
}

const log = (line: string) => process.stderr.write(`${new Date().toISOString()} ${line}\n`);

function proxyOptions(config: Config, upstream: string) {
  return {
    upstream,
    policy: policyOf(config),
    maxRows: config.maxRows,
    statementTimeoutMs: config.statementTimeoutMs,
    audit: config.audit ? new AuditLog(config.audit) : undefined,
    log,
  };
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

async function main(): Promise<void> {
  let inv;
  try {
    inv = parseInvocation(process.argv.slice(2));
  } catch (err) {
    fail(`${err instanceof Error ? err.message : err}\nRun pgleash --help for usage.`);
  }
  if (inv.help) {
    process.stdout.write(HELP);
    return;
  }
  if (inv.version) {
    process.stdout.write(`${VERSION}\n`);
    return;
  }
  const { config } = inv;

  if (inv.command === 'check') {
    const sql = inv.args.length > 0 ? inv.args.join(' ') : await readStdin();
    await initPolicy();
    const d = checkSql(sql, policyOf(config));
    if (inv.json) process.stdout.write(`${JSON.stringify(d)}\n`);
    else if (d.allowed) process.stdout.write(`allowed (${d.statements.join(', ') || 'empty query'})\n`);
    else process.stdout.write(`blocked [${d.rule}]: ${d.reason}\n`);
    process.exit(d.allowed ? 0 : 1);
  }

  if (!config.upstream) fail('no upstream database. Set PGLEASH_UPSTREAM or pass --upstream postgres://...');
  let upstream;
  try {
    upstream = parseUpstreamUrl(config.upstream);
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err));
  }

  if (inv.command === 'mcp') {
    const { runMcp } = await import('./mcp.ts');
    await runMcp(proxyOptions(config, config.upstream), VERSION);
    return;
  }

  const generated = config.token === undefined;
  const token = config.token ?? randomBytes(18).toString('base64url');
  const opts = proxyOptions(config, config.upstream);
  let proxy;
  try {
    proxy = await startProxy({ ...opts, host: config.host, port: config.port, token });
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err));
  }

  const limits = [
    config.mode,
    config.maxRows > 0 ? `max ${config.maxRows} rows` : 'no row cap',
    `${config.statementTimeoutMs / 1000}s statement timeout`,
  ];
  process.stderr.write(
    [
      `pgleash ${VERSION} (${limits.join(', ')})`,
      `upstream:  ${upstream.host}:${upstream.port}/${upstream.database} as ${upstream.user} (sslmode=${upstream.sslmode})`,
      `listening: ${proxy.host}:${proxy.port}`,
      config.denyTables.length ? `off-limits tables:  ${config.denyTables.join(', ')}` : '',
      config.denyColumns.length ? `off-limits columns: ${config.denyColumns.join(', ')}` : '',
      config.audit ? `audit log: ${config.audit}` : '',
      '',
      'Give your agent this connection string (not the upstream one):',
      `  postgres://agent:${encodeURIComponent(token)}@${proxy.host}:${proxy.port}/${encodeURIComponent(upstream.database)}`,
      generated ? '  (random token; set PGLEASH_TOKEN to keep it the same across restarts)' : '',
      '',
    ]
      .filter((line, i, all) => line !== '' || all[i - 1] !== '')
      .join('\n') + '\n',
  );

  const stop = async () => {
    await proxy.close();
    await opts.audit?.close();
    process.exit(0);
  };
  process.on('SIGINT', () => void stop());
  process.on('SIGTERM', () => void stop());
}

main().catch((err) => fail(err instanceof Error ? err.stack ?? err.message : String(err)));
