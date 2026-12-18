import type { ActionPolicyDecision } from "../../core/action-policy.ts";
import type { CredentialProfile } from "../../core/types.ts";

export const DEFAULT_RUN_LIMIT = 5_000;
export const DEFAULT_RUN_TREND_DAYS = 30;
export const MAX_RUN_TREND_DAYS = 90;

export type RunLogCaller = "http" | "mcp" | "web";

/**
 * One recent action run shown by the local runtime.
 */
export interface RunLog {
  id: string;
  remoteExecutionId?: string;
  service: string;
  actionId: string;
  caller: RunLogCaller;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  ok: boolean;
  connectionId?: string;
  connectionProfile?: CredentialProfile;
  runtimeTokenId?: string;
  /** Isolation scope of the token that made the run; absent for operator and unscoped runs. */
  scope?: string;
  policy?: ActionPolicyDecision;
  inputSummary?: unknown;
  outputSummary?: unknown;
  errorCode?: string;
  errorMessage?: string;
}

export interface RunLogListInput {
  limit?: number;
  cursor?: string;
  service?: string;
  actionId?: string;
  caller?: RunLogCaller;
  ok?: boolean;
  /** Only runs of this scope; omit for every run (operator view). */
  scope?: string;
}

export interface RunLogPage {
  items: RunLog[];
  nextCursor?: string;
}

export interface RunLogTrendBucket {
  /** UTC calendar day in YYYY-MM-DD format. */
  day: string;
  service: string;
  count: number;
}

export interface RunLogTrendInput {
  /** Number of UTC calendar days to include, ending on today (UTC). Defaults to 30. */
  days?: number;
  /** Only include runs of this scope; omit for every scope (operator view). */
  scope?: string;
  /** Optional UTC timestamp in epoch milliseconds used to anchor the day window (primarily for tests). */
  now?: number;
}

export interface RunLogTrend {
  days: number;
  startDay: string;
  endDay: string;
  buckets: RunLogTrendBucket[];
}

export interface RunLogTrendWindow {
  days: number;
  startDay: string;
  endDay: string;
  startIso: string;
  endExclusiveIso: string;
}

const UTC_DAY_MS = 86_400_000;
const ISO_DAY_PREFIX = /^\d{4}-\d{2}-\d{2}/;

/** Format an epoch timestamp as a UTC calendar date key (`YYYY-MM-DD`). */
export function formatUtcDay(timestampMs: number): string {
  return new Date(timestampMs).toISOString().slice(0, 10);
}

/** Extract the UTC calendar date key (`YYYY-MM-DD`) from a run's `startedAt` timestamp. */
export function runLogUtcDay(startedAt: string): string | undefined {
  if (ISO_DAY_PREFIX.test(startedAt)) {
    return startedAt.slice(0, 10);
  }
  const parsed = Date.parse(startedAt);
  return Number.isNaN(parsed) ? undefined : formatUtcDay(parsed);
}

/** Resolve the inclusive UTC calendar day bounds for a run trend query. */
export function resolveRunLogTrendWindow(input: RunLogTrendInput = {}): RunLogTrendWindow {
  const days = Math.max(1, Math.min(Math.trunc(input.days ?? DEFAULT_RUN_TREND_DAYS), MAX_RUN_TREND_DAYS));
  const referenceMs = input.now ?? Date.now();
  const reference = new Date(referenceMs);
  const endDayStartMs = Date.UTC(reference.getUTCFullYear(), reference.getUTCMonth(), reference.getUTCDate());
  const startDayStartMs = endDayStartMs - (days - 1) * UTC_DAY_MS;
  const endExclusiveMs = endDayStartMs + UTC_DAY_MS;
  const startDay = formatUtcDay(startDayStartMs);
  const endDay = formatUtcDay(endDayStartMs);

  return {
    days,
    startDay,
    endDay,
    startIso: `${startDay}T00:00:00.000Z`,
    endExclusiveIso: `${formatUtcDay(endExclusiveMs)}T00:00:00.000Z`,
  };
}

/** Aggregate daily per-service call counts in memory for non-SQL run log stores. */
export function aggregateRunLogsTrend(runs: readonly RunLog[], input: RunLogTrendInput = {}): RunLogTrend {
  const window = resolveRunLogTrendWindow(input);
  const counts = new Map<string, RunLogTrendBucket>();

  for (const run of runs) {
    if (input.scope !== undefined && run.scope !== input.scope) {
      continue;
    }
    const day = runLogUtcDay(run.startedAt);
    if (!day || day < window.startDay || day > window.endDay) {
      continue;
    }
    const key = `${day}\0${run.service}`;
    const existing = counts.get(key);
    if (existing) {
      existing.count += 1;
    } else {
      counts.set(key, { day, service: run.service, count: 1 });
    }
  }

  const buckets = [...counts.values()].sort(
    (left, right) => left.day.localeCompare(right.day) || left.service.localeCompare(right.service),
  );

  return {
    days: window.days,
    startDay: window.startDay,
    endDay: window.endDay,
    buckets,
  };
}

export interface RunLogWriteResult {
  retentionApplied: boolean;
}

export interface RunLogCursor {
  startedAt: string;
  id: string;
}

export function encodeRunLogCursor(run: RunLog): string {
  return encodeURIComponent(JSON.stringify({ startedAt: run.startedAt, id: run.id } satisfies RunLogCursor));
}

export function decodeRunLogCursor(cursor: string | undefined): RunLogCursor | undefined {
  if (cursor === undefined || cursor === "") {
    return undefined;
  }

  const value = JSON.parse(decodeURIComponent(cursor)) as Partial<RunLogCursor>;
  if (typeof value.startedAt !== "string" || typeof value.id !== "string") {
    throw new Error("Invalid run log cursor.");
  }

  return {
    startedAt: value.startedAt,
    id: value.id,
  };
}

/**
 * Storage contract for recent action run logs.
 */
export interface IRunLogStore {
  add(run: RunLog): Promise<RunLogWriteResult>;
  get(id: string): Promise<RunLog | undefined>;
  list(input?: RunLogListInput): Promise<RunLogPage>;
  /** Aggregate daily per-service run counts over a UTC day window without scanning raw run payloads. */
  trend(input?: RunLogTrendInput): Promise<RunLogTrend>;
  /** Delete every run recorded for the scope, for example when a tenant is offboarded. Returns the count removed. */
  deleteByScope(scope: string): Promise<number>;
}
