// The proxy. The agent connects here with a pgleash token; pgleash connects to the real
// database with credentials the agent never sees, checks every query, and relays the rest.
import { createHash, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import net from 'node:net';
import type { AuditLog } from './audit.ts';
import { checkSql, initPolicy, type Decision, type PolicyOptions, type Rule, type SchemaInfo } from './policy.ts';
import * as P from './protocol.ts';
import { connectUpstream, fetchRows, parseUpstreamUrl, sendCancel, UpstreamError, type UpstreamConfig } from './upstream.ts';

export interface ProxyOptions {
  /** postgres:// URL of the real database. Use a least-privilege role. */
  upstream: string;
  host?: string;
  port?: number;
  /** Password the agent must send. Leave undefined to accept any password (loopback only). */
  token?: string;
  policy: PolicyOptions;
  /** Rows returned per result before the rest are dropped. 0 turns the cap off. */
  maxRows?: number;
  statementTimeoutMs?: number;
  idleInTransactionTimeoutMs?: number;
  audit?: AuditLog;
  log?: (line: string) => void;
}

export interface RunningProxy {
  host: string;
  port: number;
  close(): Promise<void>;
}

// Startup parameters passed through to the real server. Anything else ("options" in
// particular, which can set arbitrary server settings) is dropped.
const FORWARDED_PARAMS = ['DateStyle', 'TimeZone', 'IntervalStyle', 'extra_float_digits', 'search_path'];

const HINTS: Partial<Record<Rule, string>> = {
  'statement-type': 'pgleash only lets this connection run the statements its mode allows. Ask a person to run this one.',
  'multi-statement': 'Send each statement as its own query.',
  'unbounded-write': 'Add a WHERE clause that names a column, so the change is limited to the rows you mean.',
  'read-write-transaction': 'This connection is read-only. Ask a person to run changes.',
  setting: 'The session settings are fixed by pgleash.',
  'deny-table': 'This table is marked off limits in the pgleash config.',
  'deny-column': 'This column is marked off limits in the pgleash config. Select the other columns by name.',
  'deny-function': 'This function can change server state or bypass the guardrails.',
  'parse-error': 'Check the SQL syntax.',
};

const isLoopback = (host: string): boolean => host === 'localhost' || host === '::1' || host.startsWith('127.');

function sameSecret(a: string, b: string): boolean {
  const ha = createHash('sha256').update(a).digest();
  const hb = createHash('sha256').update(b).digest();
  return timingSafeEqual(ha, hb);
}

interface Shared {
  opts: ProxyOptions;
  upstream: UpstreamConfig;
  marker: RegExp;
  markerPrefix: string;
  sessions: Map<number, Session>;
  maxRows: number;
  denyColumns: Set<string>;
  schema?: SchemaInfo;
  log: (line: string) => void;
}

class Session {
  readonly pid: number;
  readonly key = randomInt(1, 2 ** 31 - 1);
  private readonly shared: Shared;
  private readonly client: net.Socket;
  private up?: net.Socket;
  private upPid = 0;
  private upKey = 0;
  private state: 'startup' | 'password' | 'connecting' | 'ready' | 'closed' = 'startup';
  private readonly fromClient = new P.MessageReader(true);
  private readonly fromUpstream = new P.MessageReader(false);
  private readonly queued: P.Message[] = [];
  private startupParams: Record<string, string> = {};
  private user = '';
  private app = '';

  private readonly blocked = new Map<number, Decision>();
  private nextBlockId = 1;

  // Per result set
  private rows = 0;
  private mask: Set<number> | null = null;
  private maskedNames: string[] = [];

  private upPaused = false;
  private clientPaused = false;

  constructor(shared: Shared, client: net.Socket, pid: number) {
    this.shared = shared;
    this.client = client;
    this.pid = pid;
    client.setNoDelay(true);
    client.on('data', (chunk: Buffer) => this.onClientData(chunk));
    client.on('error', () => this.close());
    client.on('close', () => this.close());
  }

  // ---- client side -------------------------------------------------------

  private onClientData(chunk: Buffer): void {
    this.fromClient.push(chunk);
    try {
      let m: P.Message | null;
      while (this.state !== 'closed' && (m = this.fromClient.next())) {
        if (this.state === 'startup') this.onStartup(m);
        else if (this.state === 'password') this.onPassword(m);
        else if (this.state === 'connecting') this.queued.push(m);
        else this.onClientMessage(m);
      }
    } catch (err) {
      this.fatal('08P01', err instanceof Error ? err.message : String(err));
    }
  }

  private onStartup(m: P.Message): void {
    const { code, params } = P.parseStartup(m.payload);
    if (code === P.SSL_REQUEST || code === P.GSSENC_REQUEST) {
      this.client.write(Buffer.from('N')); // plain TCP on the agent side; bind to loopback
      return;
    }
    if (code === P.CANCEL_REQUEST) {
      this.shared.sessions.get(m.payload.readInt32BE(4))?.cancel(m.payload.readInt32BE(8));
      this.close();
      return;
    }
    if (code >> 16 !== 3) {
      this.fatal('0A000', `unsupported frontend protocol ${code >> 16}.${code & 0xffff}`);
      return;
    }
    this.fromClient.startup = false;
    const extensions = Object.keys(params).filter((k) => k.startsWith('_pq_.'));
    if ((code & 0xffff) > 0 || extensions.length > 0) this.client.write(P.negotiateProtocolVersion(0, extensions));
    if (params.replication && !['false', 'off', 'no', '0'].includes(params.replication.toLowerCase())) {
      this.fatal('0A000', 'pgleash does not proxy replication connections');
      return;
    }
    this.startupParams = params;
    this.user = params.user ?? '';
    this.app = params.application_name ?? '';
    if (this.shared.opts.token !== undefined) {
      this.state = 'password';
      this.client.write(P.authCleartextPassword());
    } else {
      this.connect();
    }
  }

  private onPassword(m: P.Message): void {
    if (m.type !== 'p') {
      this.fatal('08P01', 'expected a password message');
      return;
    }
    const [password] = P.readCString(m.payload, 0);
    if (!sameSecret(password, this.shared.opts.token ?? '')) {
      this.shared.opts.audit?.write({ session: this.pid, event: 'auth-failed', user: this.user, app: this.app });
      this.fatal('28P01', `password authentication failed for user "${this.user}"`);
      return;
    }
    this.connect();
  }

  private connect(): void {
    this.state = 'connecting';
    const { opts } = this.shared;
    const setup: string[] = [];
    if (opts.policy.mode === 'read-only') setup.push('SET default_transaction_read_only = on');
    setup.push(`SET statement_timeout = ${Math.max(0, Math.floor(opts.statementTimeoutMs ?? 10_000))}`);
    setup.push(`SET idle_in_transaction_session_timeout = ${Math.max(0, Math.floor(opts.idleInTransactionTimeoutMs ?? 60_000))}`);

    const startupParams: Record<string, string> = { application_name: this.app ? `pgleash:${this.app}`.slice(0, 63) : 'pgleash' };
    for (const k of FORWARDED_PARAMS) {
      const v = this.startupParams[k];
      if (v !== undefined) startupParams[k] = v;
    }

    connectUpstream(this.shared.upstream, { startupParams, setupSql: setup.join('; ') })
      .then((up) => {
        if (this.state === 'closed') {
          up.socket.destroy();
          return;
        }
        this.up = up.socket;
        this.upPid = up.pid;
        this.upKey = up.key;
        const hello = [P.authOk()];
        for (const [k, v] of up.params) hello.push(P.parameterStatus(k, v));
        hello.push(P.backendKeyData(this.pid, this.key), P.readyForQuery('I'));
        this.client.write(Buffer.concat(hello));
        this.shared.opts.audit?.write({ session: this.pid, event: 'connect', user: this.user, app: this.app, mode: opts.policy.mode });

        up.socket.on('data', (chunk: Buffer) => this.onUpstreamData(chunk));
        up.socket.on('error', () => this.upstreamGone());
        up.socket.on('close', () => this.upstreamGone());
        up.socket.resume();
        this.state = 'ready';
        if (up.pending.length > 0) this.onUpstreamData(up.pending);
        for (const m of this.queued.splice(0)) this.onClientMessage(m);
      })
      .catch((err: unknown) => {
        const code = err instanceof UpstreamError ? err.code : '08006';
        this.shared.log(`session ${this.pid}: upstream connection failed: ${err instanceof Error ? err.message : err}`);
        this.fatal(code, `pgleash could not connect to the database: ${err instanceof Error ? err.message : err}`);
      });
  }

  private onClientMessage(m: P.Message): void {
    switch (m.type) {
      case 'Q': {
        const [sql] = P.readCString(m.payload, 0);
        const d = this.decide(sql, 'query');
        this.toUpstream(d.allowed ? m.raw : P.query(this.blockedSql(d)));
        return;
      }
      case 'P': {
        const { name, sql } = P.parseParse(m.payload);
        const d = this.decide(sql, 'prepare');
        this.toUpstream(d.allowed ? m.raw : P.buildParse(name, this.blockedSql(d)));
        return;
      }
      case 'F':
        this.fatal('0A000', 'pgleash does not allow fast-path function calls');
        return;
      case 'X':
        this.toUpstream(m.raw);
        this.close();
        return;
      default:
        this.toUpstream(m.raw);
    }
  }

  private decide(sql: string, kind: 'query' | 'prepare'): Decision {
    const d = checkSql(sql, this.shared.opts.policy, this.shared.schema);
    this.shared.opts.audit?.write({
      session: this.pid,
      user: this.user,
      app: this.app,
      kind,
      sql: sql.length > 10_000 ? `${sql.slice(0, 10_000)}…` : sql,
      allowed: d.allowed,
      ...(d.allowed ? {} : { rule: d.rule, reason: d.reason }),
    });
    if (!d.allowed) {
      const oneLine = sql.replace(/\s+/g, ' ').trim();
      this.shared.log(`blocked [${d.rule}] ${d.reason}: ${oneLine.length > 200 ? `${oneLine.slice(0, 200)}…` : oneLine}`);
    }
    return d;
  }

  /**
   * A blocked statement is swapped for one that fails on the server with a marker in its
   * message. The real server then produces the error, so transaction state and message
   * order stay exactly what the client expects. pgleash rewrites that error on the way back.
   */
  private blockedSql(d: Decision): string {
    const id = this.nextBlockId++;
    this.blocked.set(id, d);
    if (this.blocked.size > 1000) this.blocked.delete(this.blocked.keys().next().value!);
    return `SELECT 1 FROM "${this.shared.markerPrefix}${id}"`;
  }

  // ---- upstream side -----------------------------------------------------

  private onUpstreamData(chunk: Buffer): void {
    this.fromUpstream.push(chunk);
    try {
      let m: P.Message | null;
      while (this.state === 'ready' && (m = this.fromUpstream.next())) this.onUpstreamMessage(m);
    } catch (err) {
      this.fatal('08P01', `bad message from the database: ${err instanceof Error ? err.message : err}`);
    }
  }

  private onUpstreamMessage(m: P.Message): void {
    switch (m.type) {
      case 'T': {
        this.rows = 0;
        this.mask = null;
        this.maskedNames = [];
        if (this.shared.denyColumns.size > 0) {
          const names = P.rowDescriptionNames(m.payload);
          const mask = new Set<number>();
          names.forEach((n, i) => {
            if (this.shared.denyColumns.has(n.toLowerCase())) {
              mask.add(i);
              this.maskedNames.push(n);
            }
          });
          if (mask.size > 0) this.mask = mask;
        }
        this.toClient(m.raw);
        return;
      }
      case 'D': {
        this.rows++;
        if (this.shared.maxRows > 0 && this.rows > this.shared.maxRows) return;
        this.toClient(this.mask ? P.maskDataRow(m.payload, this.mask) : m.raw);
        return;
      }
      case 'C':
        this.endResult(m);
        return;
      case 'E': {
        const fields = P.parseFields(m.payload);
        const hit = fields.M ? this.shared.marker.exec(fields.M) : null;
        const d = hit ? this.blocked.get(Number(hit[1])) : undefined;
        if (hit) this.blocked.delete(Number(hit[1]));
        this.toClient(
          d
            ? P.errorResponse({
                S: 'ERROR',
                V: 'ERROR',
                C: '42501',
                M: `pgleash blocked this query: ${d.reason}`,
                H: d.rule ? HINTS[d.rule] : undefined,
              })
            : m.raw,
        );
        this.rows = 0;
        this.mask = null;
        return;
      }
      default:
        this.toClient(m.raw);
    }
  }

  private endResult(m: P.Message): void {
    const { maxRows, opts } = this.shared;
    const out: Buffer[] = [];
    let raw = m.raw;
    if (maxRows > 0 && this.rows > maxRows) {
      out.push(
        P.errorResponse(
          {
            S: 'NOTICE',
            V: 'NOTICE',
            C: '01000',
            M: `pgleash: result truncated to ${maxRows} rows (the query returned ${this.rows})`,
            H: 'Add a LIMIT or a narrower WHERE clause.',
          },
          'N',
        ),
      );
      const [tag] = P.readCString(m.payload, 0);
      const t = /^(SELECT|FETCH) \d+$/.exec(tag);
      if (t) raw = P.message('C', P.cstr(`${t[1]} ${maxRows}`));
      opts.audit?.write({ session: this.pid, event: 'truncated', rows: this.rows, delivered: maxRows });
    }
    if (this.maskedNames.length > 0 && this.rows > 0) {
      opts.audit?.write({ session: this.pid, event: 'masked', columns: this.maskedNames });
    }
    out.push(raw);
    this.toClient(out.length === 1 ? raw : Buffer.concat(out));
    this.rows = 0;
    this.mask = null;
    this.maskedNames = [];
  }

  // ---- plumbing ----------------------------------------------------------

  private toClient(buf: Buffer): void {
    if (this.client.destroyed) return;
    if (!this.client.write(buf) && this.up && !this.upPaused) {
      this.upPaused = true;
      this.up.pause();
      this.client.once('drain', () => {
        this.upPaused = false;
        this.up?.resume();
      });
    }
  }

  private toUpstream(buf: Buffer): void {
    const up = this.up;
    if (!up || up.destroyed) return;
    if (!up.write(buf) && !this.clientPaused) {
      this.clientPaused = true;
      this.client.pause();
      up.once('drain', () => {
        this.clientPaused = false;
        this.client.resume();
      });
    }
  }

  cancel(key: number): void {
    if (key !== this.key || !this.upPid) return;
    sendCancel(this.shared.upstream, this.upPid, this.upKey).catch(() => {});
  }

  private upstreamGone(): void {
    if (this.state === 'closed') return;
    this.fatal('08006', 'the database closed the connection');
  }

  private fatal(code: string, message: string): void {
    if (this.state !== 'closed' && !this.client.destroyed) {
      this.client.end(P.errorResponse({ S: 'FATAL', V: 'FATAL', C: code, M: message }));
    }
    this.close();
  }

  close(): void {
    if (this.state === 'closed') return;
    this.state = 'closed';
    this.shared.sessions.delete(this.pid);
    if (this.up && !this.up.destroyed) this.up.end(P.terminate());
    if (!this.client.destroyed) this.client.end();
  }
}

export async function startProxy(opts: ProxyOptions): Promise<RunningProxy> {
  await initPolicy();
  const host = opts.host ?? '127.0.0.1';
  if (opts.token === undefined && !isLoopback(host)) {
    throw new Error('refusing to listen on a non-loopback address without a token');
  }
  const markerPrefix = `pgleash_blocked_${randomBytes(6).toString('hex')}_`;
  const shared: Shared = {
    opts,
    upstream: parseUpstreamUrl(opts.upstream),
    markerPrefix,
    marker: new RegExp(`${markerPrefix}(\\d+)`),
    sessions: new Map(),
    maxRows: opts.maxRows ?? 1000,
    denyColumns: new Set((opts.policy.denyColumns ?? []).map((c) => c.toLowerCase())),
    log: opts.log ?? (() => {}),
  };

  // With denied columns, pgleash needs to know which tables and views contain them, so it
  // can block SELECT * over those. Loaded now and refreshed every minute.
  let refresh: NodeJS.Timeout | undefined;
  if (shared.denyColumns.size > 0) {
    shared.schema = await loadSchema(shared.upstream, [...shared.denyColumns]);
    refresh = setInterval(() => {
      loadSchema(shared.upstream, [...shared.denyColumns])
        .then((schema) => (shared.schema = schema))
        .catch((err: unknown) => shared.log(`schema refresh failed: ${err instanceof Error ? err.message : err}`));
    }, 60_000);
    refresh.unref();
  }

  let nextPid = 1;
  const server = net.createServer((socket) => {
    const pid = nextPid++;
    shared.sessions.set(pid, new Session(shared, socket, pid));
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(opts.port ?? 6433, host, () => {
      server.off('error', reject);
      resolve();
    });
  });
  const address = server.address() as net.AddressInfo;

  return {
    host,
    port: address.port,
    close: () =>
      new Promise<void>((resolve) => {
        if (refresh) clearInterval(refresh);
        for (const s of shared.sessions.values()) s.close();
        server.close(() => resolve());
      }),
  };
}

async function loadSchema(cfg: UpstreamConfig, columns: string[]): Promise<SchemaInfo> {
  const list = columns.map((c) => `'${c.replace(/'/g, "''")}'`).join(', ');
  const rows = await fetchRows(
    cfg,
    `SELECT n.nspname, c.relname
       FROM pg_catalog.pg_attribute a
       JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE a.attnum > 0 AND NOT a.attisdropped
        AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
        AND lower(a.attname) IN (${list})`,
  );
  const sensitiveRelations = new Set<string>();
  for (const [schema, name] of rows) {
    if (!schema || !name) continue;
    sensitiveRelations.add(name.toLowerCase());
    sensitiveRelations.add(`${schema.toLowerCase()}.${name.toLowerCase()}`);
  }
  return { sensitiveRelations };
}
