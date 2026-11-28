import { createWriteStream, type WriteStream } from 'node:fs';

/** Appends one JSON object per line. Every query the agent sends is recorded, allowed or not. */
export class AuditLog {
  private readonly stream: WriteStream;

  constructor(path: string) {
    this.stream = createWriteStream(path, { flags: 'a', mode: 0o600 });
  }

  write(entry: Record<string, unknown>): void {
    this.stream.write(`${JSON.stringify({ ts: new Date().toISOString(), ...entry })}\n`);
  }

  close(): Promise<void> {
    return new Promise((resolve) => this.stream.end(resolve));
  }
}
