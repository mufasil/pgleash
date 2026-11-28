// Opens the real database connection with credentials only pgleash holds.
import { readFileSync } from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';
import * as P from './protocol.ts';
import { md5Password, ScramClient } from './scram.ts';

export type SslMode = 'disable' | 'prefer' | 'require' | 'verify-ca' | 'verify-full';

export interface UpstreamConfig {
  host: string;
  port: number;
  user: string;
  password?: string;
  database: string;
  sslmode: SslMode;
  ca?: Buffer;
}

export class UpstreamError extends Error {
  readonly code: string;
  constructor(message: string, code = '08006') {
    super(message);
    this.code = code;
  }
}

const SSL_MODES: SslMode[] = ['disable', 'prefer', 'require', 'verify-ca', 'verify-full'];

/** Parses postgres://user:password@host:port/database?sslmode=require&sslrootcert=/path/ca.pem */
export function parseUpstreamUrl(url: string): UpstreamConfig {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new Error('the upstream must be a postgres:// URL');
  }
  if (u.protocol !== 'postgres:' && u.protocol !== 'postgresql:') {
    throw new Error('the upstream must be a postgres:// URL');
  }
  const user = decodeURIComponent(u.username);
  if (!user) throw new Error('the upstream URL needs a user name');
  const sslmode = (u.searchParams.get('sslmode') ?? 'prefer') as SslMode;
  if (!SSL_MODES.includes(sslmode)) throw new Error(`unsupported sslmode "${sslmode}"`);
  const rootCert = u.searchParams.get('sslrootcert');
  return {
    host: u.hostname.replace(/^\[(.*)\]$/, '$1') || 'localhost',
    port: u.port ? Number(u.port) : 5432,
    user,
    password: u.password ? decodeURIComponent(u.password) : undefined,
    database: decodeURIComponent(u.pathname.slice(1)) || user,
    sslmode,
    ca: rootCert ? readFileSync(rootCert) : undefined,
  };
}

/** Reads whole messages from a socket during the handshake. */
class HandshakeReader {
  private readonly reader = new P.MessageReader(false);
  private wake?: () => void;
  private failure?: Error;
  private readonly socket: net.Socket;
  private readonly onData = (chunk: Buffer) => {
    this.reader.push(chunk);
    this.wake?.();
  };
  private readonly onError = (err: Error) => {
    this.failure = err;
    this.wake?.();
  };
  private readonly onClose = () => {
    this.failure ??= new UpstreamError('the upstream server closed the connection');
    this.wake?.();
  };

  constructor(socket: net.Socket, pending?: Buffer) {
    this.socket = socket;
    if (pending?.length) this.reader.push(pending);
    socket.on('data', this.onData);
    socket.on('error', this.onError);
    socket.on('close', this.onClose);
  }

  async next(): Promise<P.Message> {
    for (;;) {
      const m = this.reader.next();
      if (m) return m;
      if (this.failure) throw this.failure;
      await new Promise<void>((resolve) => (this.wake = resolve));
      this.wake = undefined;
    }
  }

  /** Stops reading and returns any bytes that arrived after the last message. */
  detach(): Buffer {
    this.socket.off('data', this.onData);
    this.socket.off('error', this.onError);
    this.socket.off('close', this.onClose);
    this.socket.pause();
    return this.reader.take();
  }
}

function connectTcp(cfg: UpstreamConfig, timeoutMs: number): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: cfg.host, port: cfg.port });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new UpstreamError(`timed out connecting to ${cfg.host}:${cfg.port}`));
    }, timeoutMs);
    socket.once('connect', () => {
      clearTimeout(timer);
      socket.setNoDelay(true);
      socket.setKeepAlive(true, 30_000);
      resolve(socket);
    });
    socket.once('error', (err) => {
      clearTimeout(timer);
      reject(new UpstreamError(`could not reach ${cfg.host}:${cfg.port} (${err.message})`));
    });
  });
}

function readOneByte(socket: net.Socket): Promise<number> {
  return new Promise((resolve, reject) => {
    const onData = (chunk: Buffer) => {
      cleanup();
      if (chunk.length !== 1) reject(new UpstreamError('unexpected reply to the SSL request'));
      else resolve(chunk[0]!);
    };
    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };
    const cleanup = () => {
      socket.off('data', onData);
      socket.off('error', onError);
      socket.pause();
    };
    socket.on('data', onData);
    socket.on('error', onError);
  });
}

async function negotiateSsl(socket: net.Socket, cfg: UpstreamConfig): Promise<net.Socket> {
  if (cfg.sslmode === 'disable') return socket;
  socket.write(P.sslRequest());
  const answer = await readOneByte(socket);
  if (answer === 0x4e /* N */) {
    if (cfg.sslmode === 'prefer') return socket;
    throw new UpstreamError(`the upstream server does not accept SSL, but sslmode is ${cfg.sslmode}`);
  }
  if (answer !== 0x53 /* S */) throw new UpstreamError('unexpected reply to the SSL request');
  const verify = cfg.sslmode === 'verify-ca' || cfg.sslmode === 'verify-full';
  const secure = tls.connect({
    socket,
    servername: net.isIP(cfg.host) ? undefined : cfg.host,
    rejectUnauthorized: verify,
    ca: cfg.ca,
    checkServerIdentity: cfg.sslmode === 'verify-full' ? tls.checkServerIdentity : () => undefined,
  });
  await new Promise<void>((resolve, reject) => {
    secure.once('secureConnect', resolve);
    secure.once('error', (err) => reject(new UpstreamError(`SSL handshake with the upstream failed (${err.message})`)));
  });
  return secure;
}

export interface UpstreamSession {
  socket: net.Socket;
  /** ParameterStatus values reported by the server, after the setup query ran. */
  params: Map<string, string>;
  pid: number;
  key: number;
  /** Bytes already received after the handshake finished. */
  pending: Buffer;
}

export interface ConnectOptions {
  startupParams?: Record<string, string>;
  /** Run once after login, e.g. "SET default_transaction_read_only = on". */
  setupSql?: string;
  timeoutMs?: number;
}

export async function connectUpstream(cfg: UpstreamConfig, opts: ConnectOptions = {}): Promise<UpstreamSession> {
  let socket = await connectTcp(cfg, opts.timeoutMs ?? 10_000);
  try {
    socket = await negotiateSsl(socket, cfg);
    const reader = new HandshakeReader(socket);
    socket.resume();
    socket.write(
      P.startupMessage({ ...opts.startupParams, user: cfg.user, database: cfg.database, client_encoding: 'UTF8' }),
    );

    const params = new Map<string, string>();
    let pid = 0;
    let key = 0;
    let scram: ScramClient | undefined;
    const password = (): string => {
      if (cfg.password === undefined) throw new UpstreamError('the upstream server asked for a password, but the URL has none', '28P01');
      return cfg.password;
    };

    const readUntilReady = async (): Promise<void> => {
      for (;;) {
        const m = await reader.next();
        switch (m.type) {
          case 'R': {
            const code = m.payload.readInt32BE(0);
            if (code === 0) break;
            if (code === 3) socket.write(P.passwordMessage(password()));
            else if (code === 5) socket.write(P.passwordMessage(md5Password(cfg.user, password(), m.payload.subarray(4, 8))));
            else if (code === 10) {
              const mechanisms = m.payload.subarray(4).toString('utf8').split('\0');
              if (!mechanisms.includes('SCRAM-SHA-256')) {
                throw new UpstreamError(`unsupported SASL mechanisms: ${mechanisms.filter(Boolean).join(', ')}`);
              }
              scram = new ScramClient(password());
              socket.write(P.saslInitialResponse('SCRAM-SHA-256', scram.clientFirst()));
            } else if (code === 11) {
              if (!scram) throw new UpstreamError('unexpected SASL message');
              socket.write(P.saslResponse(scram.clientFinal(m.payload.subarray(4).toString('utf8'))));
            } else if (code === 12) {
              scram?.verifyServerFinal(m.payload.subarray(4).toString('utf8'));
            } else {
              throw new UpstreamError(`unsupported authentication method (code ${code})`);
            }
            break;
          }
          case 'S': {
            const [k, next] = P.readCString(m.payload, 0);
            params.set(k, P.readCString(m.payload, next)[0]);
            break;
          }
          case 'K':
            pid = m.payload.readInt32BE(0);
            key = m.payload.readInt32BE(4);
            break;
          case 'E': {
            const f = P.parseFields(m.payload);
            throw new UpstreamError(f.M ?? 'the upstream server returned an error', f.C);
          }
          case 'Z':
            return;
          default:
            break; // NoticeResponse, NegotiateProtocolVersion
        }
      }
    };

    await readUntilReady();
    if (opts.setupSql) {
      socket.write(P.query(opts.setupSql));
      await readUntilReady();
    }
    return { socket, params, pid, key, pending: reader.detach() };
  } catch (err) {
    socket.destroy();
    throw err;
  }
}

/** Sends a CancelRequest for an upstream backend, over a fresh connection. */
export async function sendCancel(cfg: UpstreamConfig, pid: number, key: number): Promise<void> {
  let socket = await connectTcp(cfg, 5_000);
  try {
    socket = await negotiateSsl(socket, cfg);
    await new Promise<void>((resolve) => socket.end(P.cancelRequest(pid, key), resolve));
  } finally {
    socket.destroy();
  }
}

/** Runs one query on a fresh connection and returns its rows as text. Used for schema lookups. */
export async function fetchRows(cfg: UpstreamConfig, sql: string): Promise<(string | null)[][]> {
  const up = await connectUpstream(cfg, { startupParams: { application_name: 'pgleash' } });
  const reader = new HandshakeReader(up.socket, up.pending);
  up.socket.resume();
  try {
    up.socket.write(P.query(sql));
    const rows: (string | null)[][] = [];
    let failure: UpstreamError | undefined;
    for (;;) {
      const m = await reader.next();
      if (m.type === 'D') {
        const count = m.payload.readInt16BE(0);
        const row: (string | null)[] = [];
        let i = 2;
        for (let c = 0; c < count; c++) {
          const len = m.payload.readInt32BE(i);
          row.push(len < 0 ? null : m.payload.toString('utf8', i + 4, i + 4 + len));
          i += 4 + Math.max(len, 0);
        }
        rows.push(row);
      } else if (m.type === 'E') {
        const f = P.parseFields(m.payload);
        failure = new UpstreamError(f.M ?? 'query failed', f.C);
      } else if (m.type === 'Z') {
        if (failure) throw failure;
        return rows;
      }
    }
  } finally {
    reader.detach();
    up.socket.end(P.terminate());
  }
}
