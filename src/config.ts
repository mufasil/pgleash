import { existsSync, readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import type { Mode, PolicyOptions } from './policy.ts';

export interface Config {
  upstream?: string;
  host: string;
  port: number;
  token?: string;
  mode: Mode;
  maxRows: number;
  statementTimeoutMs: number;
  denyTables: string[];
  denyColumns: string[];
  denyFunctions: string[];
  allowSettings: string[];
  allowMultiStatement: boolean;
  audit?: string;
}

export interface Invocation {
  command: 'serve' | 'check' | 'mcp';
  config: Config;
  /** Words after the command, e.g. the SQL for `check`. */
  args: string[];
  json: boolean;
  help: boolean;
  version: boolean;
}

const DEFAULTS: Config = {
  host: '127.0.0.1',
  port: 6433,
  mode: 'read-only',
  maxRows: 1000,
  statementTimeoutMs: 10_000,
  denyTables: [],
  denyColumns: [],
  denyFunctions: [],
  allowSettings: [],
  allowMultiStatement: false,
};

/** "10s", "500ms", "2m" or a number of milliseconds. */
export function parseDuration(value: string | number): number {
  if (typeof value === 'number') return value;
  const m = /^(\d+(?:\.\d+)?)\s*(ms|s|m)?$/.exec(value.trim());
  if (!m) throw new Error(`invalid duration "${value}" (use e.g. 10s, 500ms or 2m)`);
  const n = Number(m[1]);
  return Math.round(m[2] === 's' ? n * 1000 : m[2] === 'm' ? n * 60_000 : n);
}

function list(value: unknown, name: string): string[] {
  if (value === undefined) return [];
  if (Array.isArray(value) && value.every((v) => typeof v === 'string')) return value;
  throw new Error(`"${name}" must be a list of strings`);
}

function fromFile(path: string): Partial<Config> {
  let raw: Record<string, unknown>;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (err) {
    throw new Error(`could not read ${path}: ${err instanceof Error ? err.message : err}`);
  }
  const out: Partial<Config> = {};
  if (raw.upstream !== undefined) out.upstream = String(raw.upstream);
  if (raw.host !== undefined) out.host = String(raw.host);
  if (raw.port !== undefined) out.port = Number(raw.port);
  if (raw.token !== undefined) out.token = String(raw.token);
  if (raw.mode !== undefined) out.mode = raw.mode as Mode;
  if (raw.maxRows !== undefined) out.maxRows = Number(raw.maxRows);
  if (raw.statementTimeout !== undefined) out.statementTimeoutMs = parseDuration(raw.statementTimeout as string | number);
  if (raw.denyTables !== undefined) out.denyTables = list(raw.denyTables, 'denyTables');
  if (raw.denyColumns !== undefined) out.denyColumns = list(raw.denyColumns, 'denyColumns');
  if (raw.denyFunctions !== undefined) out.denyFunctions = list(raw.denyFunctions, 'denyFunctions');
  if (raw.allowSettings !== undefined) out.allowSettings = list(raw.allowSettings, 'allowSettings');
  if (raw.allowMultiStatement !== undefined) out.allowMultiStatement = Boolean(raw.allowMultiStatement);
  if (raw.audit !== undefined) out.audit = String(raw.audit);
  return out;
}

export function parseInvocation(argv: string[], env: NodeJS.ProcessEnv = process.env): Invocation {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      upstream: { type: 'string' },
      host: { type: 'string' },
      port: { type: 'string' },
      token: { type: 'string' },
      mode: { type: 'string' },
      'max-rows': { type: 'string' },
      'statement-timeout': { type: 'string' },
      'deny-table': { type: 'string', multiple: true },
      'deny-column': { type: 'string', multiple: true },
      'deny-function': { type: 'string', multiple: true },
      'allow-setting': { type: 'string', multiple: true },
      'allow-multi-statement': { type: 'boolean' },
      audit: { type: 'string' },
      config: { type: 'string' },
      json: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
      version: { type: 'boolean', short: 'v' },
    },
  });

  const [first, ...rest] = positionals;
  let command: Invocation['command'] = 'serve';
  let args = positionals;
  if (first === 'serve' || first === 'check' || first === 'mcp') {
    command = first;
    args = rest;
  } else if (first !== undefined) {
    throw new Error(`unknown command "${first}" (expected serve, check or mcp)`);
  }

  const configPath = values.config ?? (existsSync('pgleash.json') ? 'pgleash.json' : undefined);
  const file = configPath ? fromFile(configPath) : {};

  const config: Config = { ...DEFAULTS, ...file };
  config.upstream = values.upstream ?? env.PGLEASH_UPSTREAM ?? file.upstream ?? env.DATABASE_URL;
  config.token = values.token ?? env.PGLEASH_TOKEN ?? file.token;
  if (values.host !== undefined) config.host = values.host;
  if (values.port !== undefined) config.port = Number(values.port);
  if (values.mode !== undefined) config.mode = values.mode as Mode;
  if (values['max-rows'] !== undefined) config.maxRows = Number(values['max-rows']);
  if (values['statement-timeout'] !== undefined) config.statementTimeoutMs = parseDuration(values['statement-timeout']);
  if (values['deny-table']) config.denyTables = [...config.denyTables, ...values['deny-table']];
  if (values['deny-column']) config.denyColumns = [...config.denyColumns, ...values['deny-column']];
  if (values['deny-function']) config.denyFunctions = [...config.denyFunctions, ...values['deny-function']];
  if (values['allow-setting']) config.allowSettings = [...config.allowSettings, ...values['allow-setting']];
  if (values['allow-multi-statement']) config.allowMultiStatement = true;
  if (values.audit !== undefined) config.audit = values.audit;

  if (config.mode !== 'read-only' && config.mode !== 'guarded-write') {
    throw new Error(`unknown mode "${config.mode}" (expected read-only or guarded-write)`);
  }
  if (!Number.isInteger(config.port) || config.port < 0 || config.port > 65535) throw new Error('invalid port');
  if (!Number.isInteger(config.maxRows) || config.maxRows < 0) throw new Error('max-rows must be 0 or more');

  return { command, config, args, json: values.json ?? false, help: values.help ?? false, version: values.version ?? false };
}

export function policyOf(config: Config): PolicyOptions {
  return {
    mode: config.mode,
    allowMultiStatement: config.allowMultiStatement,
    denyTables: config.denyTables,
    denyColumns: config.denyColumns,
    denyFunctions: config.denyFunctions,
    allowSettings: config.allowSettings,
  };
}
