// MCP mode: the agent calls tools instead of speaking SQL over a socket. Every call still goes
// through the pgleash proxy, started in-process on a loopback port with a one-time token.
import { randomBytes } from 'node:crypto';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import pg from 'pg';
import { z } from 'zod';
import { startProxy, type ProxyOptions } from './proxy.ts';
import { parseUpstreamUrl } from './upstream.ts';

type ToolResult = { content: { type: 'text'; text: string }[]; isError?: boolean };

const text = (value: string, isError = false): ToolResult => ({ content: [{ type: 'text', text: value }], ...(isError ? { isError } : {}) });

export async function runMcp(opts: Omit<ProxyOptions, 'host' | 'port' | 'token'>, version: string): Promise<void> {
  const token = randomBytes(18).toString('base64url');
  const proxy = await startProxy({ ...opts, host: '127.0.0.1', port: 0, token });
  const database = parseUpstreamUrl(opts.upstream).database;
  const maxRows = opts.maxRows ?? 1000;

  let client: pg.Client | undefined;
  let notices: string[] = [];
  const getClient = async (): Promise<pg.Client> => {
    if (client) return client;
    const c = new pg.Client({ host: proxy.host, port: proxy.port, user: 'mcp', password: token, database });
    c.on('notice', (n) => notices.push(n.message ?? ''));
    c.on('error', () => {
      if (client === c) client = undefined;
    });
    await c.connect();
    client = c;
    return c;
  };

  const run = async (sql: string, params?: unknown[]): Promise<ToolResult> => {
    notices = [];
    try {
      const c = await getClient();
      const res = await c.query({ text: sql, values: params });
      const results = Array.isArray(res) ? res : [res];
      const body = results.map((r) => ({ command: r.command, rowCount: r.rowCount, rows: r.rows }));
      const out: Record<string, unknown> = body.length === 1 ? body[0]! : { results: body };
      if (notices.length > 0) out.notices = notices;
      return text(JSON.stringify(out, null, 2));
    } catch (err) {
      const e = err as { message?: string; hint?: string; code?: string };
      if (!e.code) client = undefined; // connection-level failure; reconnect next time
      return text(`${e.message ?? String(err)}${e.hint ? `\nHint: ${e.hint}` : ''}`, true);
    }
  };

  const readOnly = opts.policy.mode === 'read-only';
  const server = new McpServer(
    { name: 'pgleash', version },
    {
      instructions:
        `SQL runs through pgleash in ${opts.policy.mode} mode. ` +
        (readOnly ? 'Only reads are allowed. ' : 'INSERT, and UPDATE/DELETE with a WHERE clause on a column, are allowed; DDL is not. ') +
        `Send one statement per call. Results stop at ${maxRows} rows, so use LIMIT and name the columns you need. ` +
        'If a query is blocked, the error says why; do not try to work around it.',
    },
  );

  server.registerTool(
    'query',
    {
      title: 'Run SQL',
      description: `Run one SQL statement against the database through pgleash (${opts.policy.mode}). Use $1, $2... with params for values.`,
      inputSchema: {
        sql: z.string().describe('One SQL statement'),
        params: z.array(z.union([z.string(), z.number(), z.boolean(), z.null()])).optional().describe('Values for $1, $2, ...'),
      },
      annotations: { readOnlyHint: readOnly, destructiveHint: !readOnly, openWorldHint: false },
    },
    async ({ sql, params }) => run(sql, params),
  );

  server.registerTool(
    'list_tables',
    {
      title: 'List tables',
      description: 'List the tables and views in the database.',
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async () =>
      run(`SELECT table_schema, table_name, table_type
             FROM information_schema.tables
            WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
            ORDER BY table_schema, table_name`),
  );

  server.registerTool(
    'describe_table',
    {
      title: 'Describe a table',
      description: 'List the columns of one table or view.',
      inputSchema: {
        table: z.string().describe('Table name'),
        schema: z.string().optional().describe('Schema name, default public'),
      },
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ table, schema }) =>
      run(
        `SELECT column_name, data_type, is_nullable, column_default
           FROM information_schema.columns
          WHERE table_schema = $1 AND table_name = $2
          ORDER BY ordinal_position`,
        [schema ?? 'public', table],
      ),
  );

  const transport = new StdioServerTransport();
  const shutdown = async () => {
    await client?.end().catch(() => {});
    await proxy.close();
    process.exit(0);
  };
  transport.onclose = () => void shutdown();
  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());
  await server.connect(transport);
}
