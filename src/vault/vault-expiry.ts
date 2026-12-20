import type { StoredVaultSecretRecord, VaultReminderTier, VaultScope } from "./vault-types.ts";

const dayMs = 86_400_000;
const tierRank: Record<VaultReminderTier, number> = { "14d": 1, "7d": 2, "1d": 3, "expired": 4 };
const expiresAtPattern = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2}))?$/;

/** One key in a reminder payload or `expiring` listing. Never carries a secret value or hint. */
export interface VaultExpiryItem {
  scope: VaultScope;
  folder: string;
  name: string;
  provider: string | null;
  expires_at: string;
  days_left: number;
  tier: VaultReminderTier | null;
  rotation_url: string | null;
}

export interface VaultReminderPayload {
  date: string;
  count: number;
  items: VaultExpiryItem[];
}

/** True for `YYYY-MM-DD` or an ISO-8601 timestamp with an explicit zone that parses to a real instant. */
export function isValidExpiresAt(value: string): boolean {
  return expiresAtPattern.test(value) && !Number.isNaN(Date.parse(value));
}

/** Whole days until expiry, rounded up, so "expires in 3 hours" is 1 and "expired 3 hours ago" is 0. */
export function daysLeft(expiresAt: string, now: Date): number {
  return Math.ceil((Date.parse(expiresAt) - now.getTime()) / dayMs);
}

export function tierForDaysLeft(days: number): VaultReminderTier | null {
  if (days <= 0) return "expired";
  if (days <= 1) return "1d";
  if (days <= 7) return "7d";
  if (days <= 14) return "14d";
  return null;
}

/** True when `current` is more urgent than the tier already reminded (or none was sent yet). */
export function isNewTier(current: VaultReminderTier | null, reminded: VaultReminderTier | undefined): boolean {
  return current !== null && tierRank[current] > (reminded ? tierRank[reminded] : 0);
}

export function toExpiryItem(record: StoredVaultSecretRecord, now: Date): VaultExpiryItem | undefined {
  if (!record.expiresAt || !isValidExpiresAt(record.expiresAt)) return undefined;
  const days = daysLeft(record.expiresAt, now);
  return {
    scope: record.scope,
    folder: record.folder,
    name: record.name,
    provider: record.keyProvider ?? null,
    expires_at: record.expiresAt,
    days_left: days,
    tier: tierForDaysLeft(days),
    rotation_url: record.rotationUrl ?? null,
  };
}

/** Keys whose current tier is newer than their stored `reminded_tier`, soonest first. */
export function selectDueReminders(records: readonly StoredVaultSecretRecord[], now: Date): VaultExpiryItem[] {
  const due: VaultExpiryItem[] = [];
  for (const record of records) {
    const item = toExpiryItem(record, now);
    if (item && isNewTier(item.tier, record.remindedTier)) due.push(item);
  }
  return due.sort((a, b) => a.days_left - b.days_left);
}

export function utcDay(now: Date): string {
  return now.toISOString().slice(0, 10);
}
