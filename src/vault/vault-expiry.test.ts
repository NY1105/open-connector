import type { StoredVaultSecretRecord } from "./vault-types.ts";

import { describe, expect, it } from "vitest";
import { daysLeft, isNewTier, isValidExpiresAt, selectDueReminders, tierForDaysLeft } from "./vault-expiry.ts";

const now = new Date("2027-02-01T12:00:00Z");

function record(name: string, expiresAt?: string, remindedTier?: StoredVaultSecretRecord["remindedTier"]) {
  return {
    scope: "personal",
    folder: "f",
    name,
    ciphertext: "c",
    hint: "••••abcd",
    createdAt: "2026-01-01T00:00:00Z",
    updatedAt: "2026-01-01T00:00:00Z",
    expiresAt,
    remindedTier,
  } satisfies StoredVaultSecretRecord;
}

describe("vault expiry tiers", () => {
  it("validates ISO dates and zoned timestamps only", () => {
    for (const value of ["2027-03-01", "2027-03-01T00:00:00Z", "2027-03-01T08:30+08:00", "2027-03-01T00:00:00.5Z"]) {
      expect(isValidExpiresAt(value)).toBe(true);
    }
    for (const value of ["2027-3-1", "03/01/2027", "2027-03-01T00:00:00", "tomorrow", "2027-13-40", ""]) {
      expect(isValidExpiresAt(value)).toBe(false);
    }
  });

  it("rounds days left up and maps them to tiers at each boundary", () => {
    expect(daysLeft("2027-02-02T11:00:00Z", now)).toBe(1);
    expect(daysLeft("2027-02-01T12:00:00Z", now)).toBe(0);
    expect(daysLeft("2027-01-31", now)).toBe(-1);
    expect([15, 14, 8, 7, 2, 1, 0, -3].map(tierForDaysLeft)).toEqual([
      null,
      "14d",
      "14d",
      "7d",
      "7d",
      "1d",
      "expired",
      "expired",
    ]);
  });

  it("alerts only when the tier is strictly newer than the reminded tier", () => {
    expect(isNewTier("14d", undefined)).toBe(true);
    expect(isNewTier("14d", "14d")).toBe(false);
    expect(isNewTier("7d", "14d")).toBe(true);
    expect(isNewTier("14d", "7d")).toBe(false);
    expect(isNewTier("expired", "1d")).toBe(true);
    expect(isNewTier(null, undefined)).toBe(false);
  });

  it("selects due keys soonest-first and dedups already-reminded tiers", () => {
    const due = selectDueReminders(
      [
        record("NO_EXPIRY"),
        record("FAR", "2027-06-01"),
        record("TWELVE", "2027-02-13T12:00:00Z"),
        record("SIX_REMINDED_14", "2027-02-07T12:00:00Z", "14d"),
        record("SIX_REMINDED_7", "2027-02-07T12:00:00Z", "7d"),
        record("GONE", "2027-01-20", "1d"),
        record("BAD", "soon"),
      ],
      now,
    );
    expect(due.map((item) => [item.name, item.tier, item.days_left])).toEqual([
      ["GONE", "expired", -12],
      ["SIX_REMINDED_14", "7d", 6],
      ["TWELVE", "14d", 12],
    ]);
    expect(JSON.stringify(due)).not.toContain("abcd");
    expect(Object.keys(due[0]).sort()).toEqual(
      ["days_left", "expires_at", "folder", "name", "provider", "rotation_url", "scope", "tier"].sort(),
    );
  });
});
