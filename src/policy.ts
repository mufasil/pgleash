// The SQL policy. Every statement is parsed with Postgres's own parser (libpg-query),
// so pgleash sees the same tree the server will, and anything it cannot parse is blocked.
import { loadModule, parseSync } from 'libpg-query';

export type Mode = 'read-only' | 'guarded-write';

export interface PolicyOptions {
  mode: Mode;
  /** Allow more than one statement in a single query string. Off by default. */
  allowMultiStatement?: boolean;
  /** Tables the agent may not touch: "secrets" (any schema) or "public.secrets". */
  denyTables?: string[];
  /** Columns the agent may not read, by name, e.g. "password_hash". */
  denyColumns?: string[];
  /** Extra functions to block. A trailing * blocks every name with that prefix. */
  denyFunctions?: string[];
  /** Extra settings the agent may change with SET. */
  allowSettings?: string[];
}

export type Rule =
  | 'parse-error'
  | 'multi-statement'
  | 'statement-type'
  | 'select-into'
  | 'row-lock'
  | 'read-write-transaction'
  | 'setting'
  | 'unbounded-write'
  | 'deny-function'
  | 'deny-table'
  | 'deny-column';

/**
 * What pgleash knows about the live schema. The proxy loads it so that SELECT * can be
 * blocked when it would include an off-limits column.
 */
export interface SchemaInfo {
  /** Relations (lowercase "name" and "schema.name") that have at least one denied column. */
  sensitiveRelations: Set<string>;
}

export interface Decision {
  allowed: boolean;
  rule?: Rule;
  reason?: string;
  /** Top-level statement types, e.g. ["SelectStmt"]. */
  statements: string[];
}

let loading: Promise<void> | undefined;

/** Loads the parser. Call once before checkSql. */
export function initPolicy(): Promise<void> {
  loading ??= loadModule();
  return loading;
}

const READ_STATEMENTS = new Set([
  'SelectStmt',
  'ExplainStmt',
  'VariableShowStmt',
  'VariableSetStmt',
  'TransactionStmt',
  'DeclareCursorStmt',
  'FetchStmt',
  'ClosePortalStmt',
  'PrepareStmt',
  'ExecuteStmt',
  'DeallocateStmt',
  'ListenStmt',
  'UnlistenStmt',
  'DiscardStmt',
]);

const WRITE_STATEMENTS = new Set([...READ_STATEMENTS, 'InsertStmt', 'UpdateStmt', 'DeleteStmt']);

// Settings an agent may change. Everything else is blocked, which covers
// default_transaction_read_only, statement_timeout, role and session_authorization.
// client_encoding and standard_conforming_strings stay blocked on purpose: either one would
// let the server read a string literal differently from the parser pgleash checks with.
const SAFE_SETTINGS = [
  'application_name',
  'search_path',
  'timezone',
  'datestyle',
  'intervalstyle',
  'client_min_messages',
  'extra_float_digits',
  'bytea_output',
  'lc_messages',
  'lc_monetary',
  'lc_numeric',
  'lc_time',
];

// Functions that change server or session state, read server files, open other
// connections, or run SQL passed in as a string (which would skip these checks).
const DENIED_FUNCTIONS = [
  'set_config',
  'pg_terminate_backend',
  'pg_cancel_backend',
  'pg_reload_conf',
  'pg_rotate_logfile*',
  'pg_switch_wal',
  'pg_switch_xlog',
  'pg_promote',
  'pg_create_restore_point',
  'pg_log_backend_memory_contexts',
  'pg_read_file',
  'pg_read_binary_file',
  'pg_ls_*',
  'pg_stat_file',
  'pg_file_*',
  'lo_*',
  'loread',
  'lowrite',
  'dblink*',
  'pg_sleep*',
  'pg_advisory*',
  'pg_try_advisory*',
  'query_to_xml*',
  'cursor_to_xml*',
  'table_to_xml*',
  'schema_to_xml*',
  'database_to_xml*',
  'pg_notify',
  'pg_logical_emit_message',
  'pg_create_physical_replication_slot',
  'pg_create_logical_replication_slot',
  'pg_drop_replication_slot',
  'pg_copy_*',
  'pg_replication_origin_*',
  'pg_replication_slot_advance',
  'pg_logical_slot_*',
  'pg_import_system_collations',
  'pg_stat_reset*',
  'pg_stat_statements_reset',
  'pg_backup_*',
  'pg_start_backup',
  'pg_stop_backup',
  'pg_wal_replay_*',
  'setval',
];

// Read-only mode also blocks nextval, which writes to a sequence.
const DENIED_IN_READ_ONLY = ['nextval'];

const SQL_NAMES: Record<string, string> = {
  InsertStmt: 'INSERT',
  UpdateStmt: 'UPDATE',
  DeleteStmt: 'DELETE',
  MergeStmt: 'MERGE',
  DropStmt: 'DROP',
  TruncateStmt: 'TRUNCATE',
  AlterTableStmt: 'ALTER TABLE',
  CreateStmt: 'CREATE TABLE',
  CreateTableAsStmt: 'CREATE TABLE AS',
  IndexStmt: 'CREATE INDEX',
  CopyStmt: 'COPY',
  DoStmt: 'DO',
  CallStmt: 'CALL',
  GrantStmt: 'GRANT/REVOKE',
  GrantRoleStmt: 'GRANT/REVOKE',
  VacuumStmt: 'VACUUM/ANALYZE',
  LockStmt: 'LOCK',
  AlterSystemStmt: 'ALTER SYSTEM',
  CreateFunctionStmt: 'CREATE FUNCTION',
  CreateExtensionStmt: 'CREATE EXTENSION',
  LoadStmt: 'LOAD',
  ReindexStmt: 'REINDEX',
  ClusterStmt: 'CLUSTER',
  CheckPointStmt: 'CHECKPOINT',
  RefreshMatViewStmt: 'REFRESH MATERIALIZED VIEW',
  RenameStmt: 'ALTER ... RENAME',
  CreateRoleStmt: 'CREATE ROLE',
  AlterRoleStmt: 'ALTER ROLE',
  DropRoleStmt: 'DROP ROLE',
  CreateSchemaStmt: 'CREATE SCHEMA',
  ViewStmt: 'CREATE VIEW',
  CommentStmt: 'COMMENT',
  NotifyStmt: 'NOTIFY',
  CreateTrigStmt: 'CREATE TRIGGER',
  RuleStmt: 'CREATE RULE',
  AlterOwnerStmt: 'ALTER ... OWNER',
  CreatedbStmt: 'CREATE DATABASE',
  DropdbStmt: 'DROP DATABASE',
  CreateSeqStmt: 'CREATE SEQUENCE',
  AlterSeqStmt: 'ALTER SEQUENCE',
  SecLabelStmt: 'SECURITY LABEL',
};

function sqlName(type: string): string {
  return SQL_NAMES[type] ?? type.replace(/Stmt$/, '').replace(/([a-z])([A-Z])/g, '$1 $2').toUpperCase();
}

function nameMatcher(names: string[]): (name: string) => boolean {
  const exact = new Set<string>();
  const prefixes: string[] = [];
  for (const raw of names) {
    const n = raw.trim().toLowerCase();
    if (!n) continue;
    if (n.endsWith('*')) prefixes.push(n.slice(0, -1));
    else exact.add(n);
  }
  return (name) => exact.has(name) || prefixes.some((p) => name.startsWith(p));
}

interface Compiled {
  mode: Mode;
  allowMultiStatement: boolean;
  allowed: Set<string>;
  isDeniedFunction: (name: string) => boolean;
  deniedTables: { schema?: string; name: string }[];
  deniedColumns: Set<string>;
  settings: Set<string>;
}

const compiledCache = new WeakMap<PolicyOptions, Compiled>();

function compile(opts: PolicyOptions): Compiled {
  const cached = compiledCache.get(opts);
  if (cached) return cached;
  const functions = [...DENIED_FUNCTIONS, ...(opts.denyFunctions ?? [])];
  if (opts.mode === 'read-only') functions.push(...DENIED_IN_READ_ONLY);
  const compiled: Compiled = {
    mode: opts.mode,
    allowMultiStatement: opts.allowMultiStatement ?? false,
    allowed: opts.mode === 'guarded-write' ? WRITE_STATEMENTS : READ_STATEMENTS,
    isDeniedFunction: nameMatcher(functions),
    deniedTables: (opts.denyTables ?? []).map((t) => {
      const parts = t.trim().toLowerCase().split('.');
      return parts.length > 1 ? { schema: parts[0], name: parts.slice(1).join('.') } : { name: parts[0] };
    }),
    deniedColumns: new Set((opts.denyColumns ?? []).map((c) => c.trim().toLowerCase()).filter(Boolean)),
    settings: new Set([...SAFE_SETTINGS, ...(opts.allowSettings ?? [])].map((s) => s.toLowerCase())),
  };
  compiledCache.set(opts, compiled);
  return compiled;
}

type Node = Record<string, any>;

class Blocked extends Error {
  readonly rule: Rule;
  constructor(rule: Rule, reason: string) {
    super(reason);
    this.rule = rule;
  }
}

/** Walks every object in the tree, calling visit(key, value) for each property. */
function walk(node: unknown, visit: (key: string, value: any) => void): void {
  if (Array.isArray(node)) {
    for (const item of node) walk(item, visit);
  } else if (node && typeof node === 'object') {
    for (const [key, value] of Object.entries(node)) {
      visit(key, value);
      walk(value, visit);
    }
  }
}

function stringField(field: Node | undefined): string | undefined {
  const s = field?.String?.sval;
  return typeof s === 'string' ? s : undefined;
}

function hasColumnRef(node: unknown): boolean {
  let found = false;
  walk(node, (key) => {
    if (key === 'ColumnRef' || key === 'CurrentOfExpr') found = true;
  });
  return found;
}

function isFalse(arg: Node | undefined): boolean {
  const c = arg?.A_Const;
  if (!c) return false;
  if (c.ival) return !c.ival.ival;
  if (c.boolval) return !c.boolval.boolval;
  if (c.sval) return ['off', 'false', 'no', '0'].includes(String(c.sval.sval).toLowerCase());
  return false;
}

function checkStatement(type: string, stmt: Node, c: Compiled): void {
  if (!c.allowed.has(type)) {
    throw new Blocked('statement-type', `${sqlName(type)} is not allowed in ${c.mode} mode`);
  }
  switch (type) {
    case 'SelectStmt':
      if (stmt.intoClause) throw new Blocked('select-into', 'SELECT ... INTO creates a table');
      if (stmt.lockingClause && c.mode === 'read-only') {
        throw new Blocked('row-lock', 'SELECT ... FOR UPDATE/SHARE takes row locks');
      }
      break;
    case 'VariableSetStmt': {
      const name = String(stmt.name ?? '').toLowerCase();
      if (stmt.kind === 'VAR_RESET_ALL') throw new Blocked('setting', 'RESET ALL would undo the session guards');
      if (!c.settings.has(name)) {
        throw new Blocked('setting', `changing "${stmt.name ?? 'this setting'}" is not allowed`);
      }
      break;
    }
    case 'TransactionStmt':
      if (['TRANS_STMT_PREPARE', 'TRANS_STMT_COMMIT_PREPARED', 'TRANS_STMT_ROLLBACK_PREPARED'].includes(stmt.kind)) {
        throw new Blocked('statement-type', 'prepared (two-phase) transactions are not allowed');
      }
      if (c.mode === 'read-only') {
        for (const opt of stmt.options ?? []) {
          const def = opt.DefElem;
          if (def?.defname === 'transaction_read_only' && isFalse(def.arg)) {
            throw new Blocked('read-write-transaction', 'READ WRITE transactions are not allowed in read-only mode');
          }
        }
      }
      break;
    case 'DiscardStmt':
      if (stmt.target === 'DISCARD_ALL') throw new Blocked('setting', 'DISCARD ALL would undo the session guards');
      break;
    case 'UpdateStmt':
    case 'DeleteStmt':
      if (!stmt.whereClause || !hasColumnRef(stmt.whereClause)) {
        throw new Blocked(
          'unbounded-write',
          `${sqlName(type)} without a WHERE clause on a column would touch every row`,
        );
      }
      break;
  }
}

function checkTree(root: Node, c: Compiled, schema?: SchemaInfo): void {
  // Tables and views in the query, and what each alias points at. Used to resolve u.* and
  // whole-row references like SELECT u FROM users u.
  const relations: { schema?: string; name: string }[] = [];
  const aliases = new Map<string, { schema?: string; name: string }>();
  if (c.deniedColumns.size > 0) {
    // A CTE's own columns are checked inside its query, so a reference to it is not a table.
    const ctes = new Set<string>();
    walk(root, (key, value) => {
      if (key === 'CommonTableExpr' && typeof value?.ctename === 'string') ctes.add(value.ctename.toLowerCase());
    });
    walk(root, (_key, value) => {
      if (!value || typeof value !== 'object' || typeof value.relname !== 'string') return;
      if (!value.schemaname && ctes.has(value.relname.toLowerCase())) return;
      const rel = {
        name: value.relname.toLowerCase(),
        schema: typeof value.schemaname === 'string' ? value.schemaname.toLowerCase() : undefined,
      };
      relations.push(rel);
      aliases.set(rel.name, rel);
      if (typeof value.alias?.aliasname === 'string') aliases.set(value.alias.aliasname.toLowerCase(), rel);
    });
  }
  // Without schema info (pgleash check), a table might hold a denied column, so assume it does
  // for whole-row references. SELECT * is only blocked when the schema says so.
  const isSensitive = (rel: { schema?: string; name: string }): boolean =>
    !!schema && schema.sensitiveRelations.has(rel.schema ? `${rel.schema}.${rel.name}` : rel.name);

  walk(root, (key, value) => {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return;

    if (/^[A-Z]\w*Stmt$/.test(key)) checkStatement(key, value, c);

    if (typeof value.relname === 'string' && c.deniedTables.length > 0) {
      const name = value.relname.toLowerCase();
      const schemaName = typeof value.schemaname === 'string' ? value.schemaname.toLowerCase() : undefined;
      for (const t of c.deniedTables) {
        if (t.name === name && (!t.schema || t.schema === schemaName)) {
          throw new Blocked('deny-table', `table "${schemaName ? `${schemaName}.` : ''}${value.relname}" is off limits`);
        }
      }
    }

    if (key === 'FuncCall') {
      const parts: Node[] = value.funcname ?? [];
      const name = stringField(parts[parts.length - 1])?.toLowerCase() ?? '';
      if (c.isDeniedFunction(name)) throw new Blocked('deny-function', `function ${name}() is not allowed`);
      if (c.deniedColumns.size > 0) {
        walk(value.args, (k, v) => {
          if (k === 'ColumnRef' && (v.fields ?? []).some((f: Node) => f.A_Star)) {
            throw new Blocked('deny-column', `passing a whole row (*) to ${name}() could expose a denied column`);
          }
        });
      }
    }

    if (key === 'ColumnRef' && c.deniedColumns.size > 0) {
      const fields: Node[] = value.fields ?? [];
      const last = stringField(fields[fields.length - 1])?.toLowerCase();
      if (last && c.deniedColumns.has(last)) throw new Blocked('deny-column', `column "${last}" is off limits`);
      const rowRel = fields.length === 1 && last ? aliases.get(last) : undefined;
      if (rowRel && (!schema || isSensitive(rowRel))) {
        throw new Blocked('deny-column', `whole-row reference "${last}" could expose a denied column`);
      }
      if (fields[fields.length - 1]?.A_Star) {
        const qualifier = stringField(fields[fields.length - 2])?.toLowerCase();
        const targets = qualifier ? [aliases.get(qualifier) ?? { name: qualifier }] : relations;
        const hit = targets.find(isSensitive);
        if (hit) {
          throw new Blocked(
            'deny-column',
            `SELECT * on "${hit.name}" would include an off-limits column; list the columns you need`,
          );
        }
      }
    }
  });
}

/**
 * Decides whether one query string may run. Synchronous; call initPolicy() first.
 * An empty string is allowed (Postgres answers it with EmptyQueryResponse).
 */
export function checkSql(sql: string, opts: PolicyOptions, schema?: SchemaInfo): Decision {
  const c = compile(opts);
  if (sql.trim() === '') return { allowed: true, statements: [] };
  let stmts: Node[];
  try {
    stmts = (parseSync(sql).stmts ?? []).map((s: Node) => s.stmt ?? {});
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { allowed: false, rule: 'parse-error', reason: `could not parse the query (${message})`, statements: [] };
  }
  const statements = stmts.map((s) => Object.keys(s)[0] ?? 'Unknown');
  if (stmts.length > 1 && !c.allowMultiStatement) {
    return {
      allowed: false,
      rule: 'multi-statement',
      reason: `send one statement at a time (this query has ${stmts.length})`,
      statements,
    };
  }
  try {
    for (const stmt of stmts) checkTree(stmt, c, schema);
  } catch (err) {
    if (err instanceof Blocked) return { allowed: false, rule: err.rule, reason: err.message, statements };
    throw err;
  }
  return { allowed: true, statements };
}
