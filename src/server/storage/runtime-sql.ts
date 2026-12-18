/**
 * Row decoding and query helpers shared by the SQL-backed runtime stores (SQLite, PostgreSQL and D1).
 */
import type { OAuthClientConfig } from "../../oauth/oauth-client-config-service.ts";
import type { ISecretCodec } from "../secrets/secret-codec-core.ts";
import type { RuntimePolicyRecord } from "./runtime-policy-store.ts";
import type {
  RunLog,
  RunLogListInput,
  RunLogPage,
  RunLogTrend,
  RunLogTrendBucket,
  RunLogTrendInput,
} from "./runtime-store.ts";
import type { RuntimeTokenRecord } from "./runtime-token-service.ts";

import { decodeRunLogCursor, encodeRunLogCursor, resolveRunLogTrendWindow } from "./runtime-store.ts";

/** One row a runtime store backend read back from its database driver. */
export type RuntimeRow = Record<string, unknown>;

export async function decodeOAuthClientConfigs(
  rows: RuntimeRow[],
  codec: ISecretCodec,
  excludedServices?: ReadonlySet<string>,
): Promise<OAuthClientConfig[]> {
  const visible = rows.filter((row) => !excludedServices?.has(readString(row, "service")));
  return Promise.all(
    visible.map(async (row) => parseJson<OAuthClientConfig>(await codec.decode(readString(row, "value")))),
  );
}

/** The `runtime_tokens` columns every token query reads back, in the order `readRuntimeTokenRow` decodes. */
export const runtimeTokenColumns =
  "id, name, token_hash, allowed_actions, blocked_actions, allowed_proxies, allowed_connections, allowed_triggers, created_at, last_used_at, scope, allow_connect";

/** Read a column the query selected as a string, rejecting anything the schema cannot produce. */
export function readString(row: RuntimeRow, key: string): string {
  const value = row[key];
  if (typeof value !== "string") {
    throw new Error(`Expected column ${key} to be a string.`);
  }

  return value;
}

/** Read an integer column returned as number or bigint across SQLite, D1, and PostgreSQL drivers. */
export function readInteger(row: RuntimeRow, key: string): number {
  const value = row[key];
  if (typeof value === "number" && Number.isInteger(value)) {
    return value;
  }
  if (typeof value === "bigint") {
    return Number(value);
  }
  throw new Error(`Expected column ${key} to be an integer.`);
}

/** Read a nullable string column, treating both SQL null and a missing column as absent. */
function readOptionalString(row: RuntimeRow, key: string): string | undefined {
  return row[key] == null ? undefined : readString(row, key);
}

/** Parse a JSON column, trusting the shape the store wrote. */
export function parseJson<T>(value: string): T {
  return JSON.parse(value) as T;
}

/** Decode a `runs` row, preferring the indexed `service` column over the serialized copy. */
export function readRunLogRow(row: RuntimeRow): RunLog {
  const run = parseJson<RunLog>(readString(row, "value"));
  return { ...run, service: readString(row, "service") };
}

/** Decode a `runtime_tokens` row into the record the token service stores. */
export function readRuntimeTokenRow(row: RuntimeRow): RuntimeTokenRecord {
  return {
    id: readString(row, "id"),
    name: readString(row, "name"),
    tokenHash: readString(row, "token_hash"),
    allowedActions: parseJson(readString(row, "allowed_actions")),
    blockedActions: parseJson(readString(row, "blocked_actions")),
    allowedProxies: parseJson(readString(row, "allowed_proxies")),
    allowedConnections: parseJson(readOptionalString(row, "allowed_connections") ?? "[]"),
    allowedTriggers: parseJson(readString(row, "allowed_triggers")),
    createdAt: readString(row, "created_at"),
    lastUsedAt: readOptionalString(row, "last_used_at"),
    scope: readOptionalString(row, "scope"),
    allowConnect: row.allow_connect === 1 || row.allow_connect === 1n ? true : undefined,
  };
}

/** Decode the single `runtime_policy` row into the record the policy store returns. */
export function readRuntimePolicyRow(row: RuntimeRow): RuntimePolicyRecord {
  return {
    rules: parseJson(readString(row, "value")),
    updatedAt: readString(row, "updated_at"),
  };
}

/**
 * List one page of `runs` with the query shared by every backend.
 *
 * `placeholder` renders the bind marker for a one-based parameter position, which is `?` on
 * SQLite and D1 and `$n` on PostgreSQL. The query asks for one row more than the page size so
 * the caller can tell a full page from the last one. `execute` runs the finished SQL against the
 * backend, synchronously or asynchronously, and returns the raw rows including that lookahead row.
 */
export async function listRunLogs(
  input: RunLogListInput,
  maxLimit: number,
  placeholder: (position: number) => string,
  execute: (sql: string, values: Array<string | number>) => readonly RuntimeRow[] | Promise<readonly RuntimeRow[]>,
): Promise<RunLogPage> {
  const limit = Math.max(1, Math.min(input.limit ?? maxLimit, maxLimit));
  const cursor = decodeRunLogCursor(input.cursor);
  const conditions: string[] = [];
  const values: Array<string | number> = [];
  const bind = (value: string | number): string => placeholder(values.push(value));
  if (cursor) {
    conditions.push(
      `(started_at < ${bind(cursor.startedAt)} or (started_at = ${bind(cursor.startedAt)} and id < ${bind(cursor.id)}))`,
    );
  }
  if (input.service) {
    conditions.push(`service = ${bind(input.service)}`);
  }
  if (input.actionId) {
    conditions.push(`action_id = ${bind(input.actionId)}`);
  }
  if (input.caller) {
    conditions.push(`caller = ${bind(input.caller)}`);
  }
  if (input.ok !== undefined) {
    conditions.push(`ok = ${bind(input.ok ? 1 : 0)}`);
  }
  if (input.scope !== undefined) {
    conditions.push(`scope = ${bind(input.scope)}`);
  }
  const where = conditions.length > 0 ? `where ${conditions.join(" and ")}` : "";
  const sql = `select service, value from runs ${where} order by started_at desc, id desc limit ${bind(limit + 1)}`;

  const runs = (await execute(sql, values)).map(readRunLogRow);
  const items = runs.slice(0, limit);

  return {
    items,
    nextCursor: runs.length > limit && items.length > 0 ? encodeRunLogCursor(items[items.length - 1]) : undefined,
  };
}

/** Detect a missing-table SQL error across SQLite, Cloudflare D1, and PostgreSQL. */
export function isMissingTableError(error: unknown, table: string): boolean {
  if (!error || typeof error !== "object") {
    return false;
  }
  const record = error as { code?: unknown; message?: unknown; cause?: unknown };
  if (record.code === "42P01") {
    return true;
  }
  const message = typeof record.message === "string" ? record.message.toLowerCase() : "";
  const lowerTable = table.toLowerCase();
  if (
    message.includes(`no such table: ${lowerTable}`) ||
    (message.includes(lowerTable) && message.includes("does not exist"))
  ) {
    return true;
  }
  return record.cause !== undefined && record.cause !== error && isMissingTableError(record.cause, table);
}

/**
 * Query daily per-service call counts for the requested UTC day window.
 *
 * Reads the compact `run_daily_counts` rollup table so 30-day history survives `runs` retention pruning,
 * falling back to grouping `runs` directly if the rollup migration has not been applied yet.
 */
export async function queryRunLogTrend(
  input: RunLogTrendInput,
  placeholder: (position: number) => string,
  execute: (sql: string, values: Array<string | number>) => readonly RuntimeRow[] | Promise<readonly RuntimeRow[]>,
): Promise<RunLogTrend> {
  const window = resolveRunLogTrendWindow(input);
  let rows: readonly RuntimeRow[];

  try {
    rows = await queryDailyCountTable(window.startDay, window.endDay, input.scope, placeholder, execute);
  } catch (error) {
    if (!isMissingTableError(error, "run_daily_counts")) {
      throw error;
    }
    rows = await queryRunsTrendFallback(window.startIso, window.endExclusiveIso, input.scope, placeholder, execute);
  }

  const buckets: RunLogTrendBucket[] = rows
    .map((row) => ({
      day: readString(row, "day"),
      service: readString(row, "service"),
      count: readTrendCount(row, "run_count"),
    }))
    .filter((bucket) => bucket.count > 0);

  return {
    days: window.days,
    startDay: window.startDay,
    endDay: window.endDay,
    buckets,
  };
}

async function queryDailyCountTable(
  startDay: string,
  endDay: string,
  scope: string | undefined,
  placeholder: (position: number) => string,
  execute: (sql: string, values: Array<string | number>) => readonly RuntimeRow[] | Promise<readonly RuntimeRow[]>,
): Promise<readonly RuntimeRow[]> {
  const values: Array<string | number> = [];
  const bind = (value: string | number): string => placeholder(values.push(value));

  if (scope !== undefined) {
    const sql = `select day, service, run_count from run_daily_counts where scope = ${bind(scope)} and day >= ${bind(startDay)} and day <= ${bind(endDay)} order by day asc, service asc`;
    return execute(sql, values);
  }

  const sql = `select day, service, cast(sum(run_count) as integer) as run_count from run_daily_counts where day >= ${bind(startDay)} and day <= ${bind(endDay)} group by day, service order by day asc, service asc`;
  return execute(sql, values);
}

async function queryRunsTrendFallback(
  startIso: string,
  endExclusiveIso: string,
  scope: string | undefined,
  placeholder: (position: number) => string,
  execute: (sql: string, values: Array<string | number>) => readonly RuntimeRow[] | Promise<readonly RuntimeRow[]>,
): Promise<readonly RuntimeRow[]> {
  const values: Array<string | number> = [];
  const bind = (value: string | number): string => placeholder(values.push(value));
  const conditions = [
    `started_at >= ${bind(startIso)}`,
    `started_at < ${bind(endExclusiveIso)}`,
    "service is not null",
  ];
  if (scope !== undefined) {
    conditions.push(`scope = ${bind(scope)}`);
  }
  const sql = `select substr(started_at, 1, 10) as day, service, cast(count(*) as integer) as run_count from runs where ${conditions.join(" and ")} group by substr(started_at, 1, 10), service order by day asc, service asc`;
  return execute(sql, values);
}

function readTrendCount(row: RuntimeRow, key: string): number {
  const value = row[key];
  if (typeof value === "string" && /^\d+$/.test(value)) {
    return Number(value);
  }
  return readInteger(row, key);
}
