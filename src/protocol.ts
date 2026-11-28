// Postgres wire protocol (v3) framing and the few messages pgleash builds or rewrites.
// Reference: https://www.postgresql.org/docs/current/protocol-message-formats.html

export const PROTOCOL_3_0 = 196608;
export const SSL_REQUEST = 80877103;
export const GSSENC_REQUEST = 80877104;
export const CANCEL_REQUEST = 80877102;

export class ProtocolError extends Error {}

export interface Message {
  /** One-letter message type, or '' for untyped startup-phase packets. */
  type: string;
  payload: Buffer;
  /** The whole message as received, for forwarding unchanged. */
  raw: Buffer;
}

/** Splits a byte stream into messages. Set `startup` while reading untyped startup packets. */
export class MessageReader {
  startup: boolean;
  private buf: Buffer = Buffer.alloc(0);
  private readonly maxLength: number;

  constructor(startup = false, maxLength = 256 * 1024 * 1024) {
    this.startup = startup;
    this.maxLength = maxLength;
  }

  push(chunk: Buffer): void {
    this.buf = this.buf.length === 0 ? chunk : Buffer.concat([this.buf, chunk]);
  }

  next(): Message | null {
    if (this.startup) {
      if (this.buf.length < 4) return null;
      const len = this.buf.readUInt32BE(0);
      if (len < 8 || len > 10_000) throw new ProtocolError(`invalid startup packet length ${len}`);
      if (this.buf.length < len) return null;
      const raw = this.buf.subarray(0, len);
      this.buf = this.buf.subarray(len);
      return { type: '', payload: raw.subarray(4), raw };
    }
    if (this.buf.length < 5) return null;
    const len = this.buf.readUInt32BE(1);
    if (len < 4 || len > this.maxLength) throw new ProtocolError(`invalid message length ${len}`);
    if (this.buf.length < len + 1) return null;
    const raw = this.buf.subarray(0, len + 1);
    this.buf = this.buf.subarray(len + 1);
    return { type: String.fromCharCode(raw[0]!), payload: raw.subarray(5), raw };
  }

  /** Bytes received but not yet returned as a message. */
  take(): Buffer {
    const rest = this.buf;
    this.buf = Buffer.alloc(0);
    return rest;
  }
}

export function int32(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeInt32BE(n);
  return b;
}

export function int16(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeInt16BE(n);
  return b;
}

export function cstr(s: string): Buffer {
  return Buffer.from(`${s}\0`, 'utf8');
}

export function readCString(buf: Buffer, offset: number): [string, number] {
  const end = buf.indexOf(0, offset);
  if (end < 0) throw new ProtocolError('unterminated string in message');
  return [buf.toString('utf8', offset, end), end + 1];
}

export function message(type: string, payload: Buffer = Buffer.alloc(0)): Buffer {
  const out = Buffer.allocUnsafe(5 + payload.length);
  out[0] = type.charCodeAt(0);
  out.writeUInt32BE(payload.length + 4, 1);
  payload.copy(out, 5);
  return out;
}

// ---- startup phase -------------------------------------------------------

export function parseStartup(payload: Buffer): { code: number; params: Record<string, string> } {
  const code = payload.readUInt32BE(0);
  const params: Record<string, string> = {};
  if (code >> 16 === 3) {
    let i = 4;
    while (i < payload.length && payload[i] !== 0) {
      const [key, a] = readCString(payload, i);
      const [value, b] = readCString(payload, a);
      params[key] = value;
      i = b;
    }
  }
  return { code, params };
}

export function startupMessage(params: Record<string, string>): Buffer {
  const parts = [int32(PROTOCOL_3_0)];
  for (const [k, v] of Object.entries(params)) parts.push(cstr(k), cstr(v));
  parts.push(Buffer.from([0]));
  const body = Buffer.concat(parts);
  return Buffer.concat([int32(body.length + 4), body]);
}

export const sslRequest = (): Buffer => Buffer.concat([int32(8), int32(SSL_REQUEST)]);

export const cancelRequest = (pid: number, key: number): Buffer =>
  Buffer.concat([int32(16), int32(CANCEL_REQUEST), int32(pid), int32(key)]);

// ---- backend messages pgleash sends to clients ---------------------------

export const authOk = (): Buffer => message('R', int32(0));
export const authCleartextPassword = (): Buffer => message('R', int32(3));
export const parameterStatus = (k: string, v: string): Buffer => message('S', Buffer.concat([cstr(k), cstr(v)]));
export const backendKeyData = (pid: number, key: number): Buffer => message('K', Buffer.concat([int32(pid), int32(key)]));
export const readyForQuery = (status = 'I'): Buffer => message('Z', Buffer.from(status));

export function negotiateProtocolVersion(newestMinor: number, unsupported: string[]): Buffer {
  return message('v', Buffer.concat([int32(newestMinor), int32(unsupported.length), ...unsupported.map(cstr)]));
}

export interface ErrorFields {
  S: string;
  V?: string;
  C: string;
  M: string;
  D?: string;
  H?: string;
}

/** ErrorResponse ('E') or NoticeResponse ('N'). */
export function errorResponse(fields: ErrorFields, type: 'E' | 'N' = 'E'): Buffer {
  const parts: Buffer[] = [];
  for (const [code, value] of Object.entries(fields)) {
    if (value !== undefined) parts.push(Buffer.from(code), cstr(value));
  }
  parts.push(Buffer.from([0]));
  return message(type, Buffer.concat(parts));
}

export function parseFields(payload: Buffer): Record<string, string> {
  const out: Record<string, string> = {};
  let i = 0;
  while (i < payload.length && payload[i] !== 0) {
    const code = String.fromCharCode(payload[i]!);
    const [value, next] = readCString(payload, i + 1);
    out[code] = value;
    i = next;
  }
  return out;
}

// ---- frontend messages pgleash sends upstream ----------------------------

export const query = (sql: string): Buffer => message('Q', cstr(sql));
export const terminate = (): Buffer => message('X');
export const passwordMessage = (s: string): Buffer => message('p', cstr(s));
export const saslInitialResponse = (mechanism: string, data: Buffer): Buffer =>
  message('p', Buffer.concat([cstr(mechanism), int32(data.length), data]));
export const saslResponse = (data: Buffer): Buffer => message('p', data);

export function parseParse(payload: Buffer): { name: string; sql: string } {
  const [name, a] = readCString(payload, 0);
  const [sql] = readCString(payload, a);
  return { name, sql };
}

export function buildParse(name: string, sql: string): Buffer {
  return message('P', Buffer.concat([cstr(name), cstr(sql), int16(0)]));
}

// ---- result rewriting ----------------------------------------------------

export function rowDescriptionNames(payload: Buffer): string[] {
  const count = payload.readInt16BE(0);
  const names: string[] = [];
  let i = 2;
  for (let f = 0; f < count; f++) {
    const [name, next] = readCString(payload, i);
    names.push(name);
    i = next + 18; // table oid, attnum, type oid, typlen, typmod, format
  }
  return names;
}

/** Replaces the masked columns of a DataRow with NULL. */
export function maskDataRow(payload: Buffer, mask: Set<number>): Buffer {
  const count = payload.readInt16BE(0);
  const parts: Buffer[] = [payload.subarray(0, 2)];
  let i = 2;
  for (let c = 0; c < count; c++) {
    const len = payload.readInt32BE(i);
    const end = i + 4 + Math.max(len, 0);
    parts.push(mask.has(c) && len !== -1 ? int32(-1) : payload.subarray(i, end));
    i = end;
  }
  return message('D', Buffer.concat(parts));
}
