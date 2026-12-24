import type { VaultKeyMetadata } from "./types.ts";

import { describe, expect, it } from "vitest";
import { pickAutofillCandidate, pickAutofillKeys } from "./autofill-policy.ts";
import { rankVaultKeys } from "./ranking.ts";
import { toVaultKeyId } from "./types.ts";

function key(path: string): VaultKeyMetadata {
  const cut = path.lastIndexOf("/");
  return {
    scope: "personal",
    folder: path.slice(0, cut),
    name: path.slice(cut + 1),
    provider: "cloudflare_vault",
    updated_at: "",
    hint: "••••",
  };
}

/** Synthetic metadata with the folder and name shapes of a real Vault. */
const vault = [
  "artifacts/open-artifacts/OWNER_KEY",
  "artifacts/open-artifacts/CREATE_TOKEN",
  "artifacts/open-artifacts/CONTENT_KEY_WRAP_SECRET",
  "apps/alpha-factory/BASIC_AUTH_PASSWORD",
  "apps/toonflow/BASIC_AUTH_PASSWORD",
  "apps/auth-gate/AUTH_KEY_SHA256",
  "board/hosts/mba-ny/BOARD_OWNER_KEY",
  "board/hosts/mba-datax/OWNER_KEY_SHA256",
  "board/hosts/mba-datax/GITLAB_WEBHOOK_SECRET",
  "finance/pft/OWNER_KEY",
  "finance/pft/INGEST_TOKEN",
  "apps/nicholasyan-site/local/DATABASE_URL",
  "apps/eatwhat/local/LINEAR_API_KEY",
  "apps/eatwhat/local/GEMINI_API_KEY",
  "apps/eatwhat/local/GOOGLE_PLACES_API_KEY",
  "apps/forex-leverager/AI_GATEWAY_API_KEY",
  "apps/forex-leverager/FINNHUB_API_KEY",
  "apps/forex-leverager/RESEND_API_KEY",
  "apps/wkll/NEON_API_KEY",
  "apps/wkll/VERCEL_ACCESS_TOKEN",
  "apps/immich/IMMICH_API_KEY",
  "apps/immich/DB_PASSWORD",
].map(key);

const host = (sub: string) => (sub ? `${sub}.nicholasyan.site` : "nicholasyan.site");
const pick = (sub: string, keys = vault, pinnedKeyId?: string) => {
  const found = pickAutofillCandidate(keys, { hostname: host(sub), pinnedKeyId });
  return found && `${found.item.folder}/${found.item.name}`;
};

describe("page-load autofill policy", () => {
  it.each([
    ["alpha", "artifacts/open-artifacts/OWNER_KEY"],
    ["toon", "artifacts/open-artifacts/OWNER_KEY"],
    ["artifacts", "artifacts/open-artifacts/OWNER_KEY"],
    ["board", "board/hosts/mba-ny/BOARD_OWNER_KEY"],
    ["finance", "finance/pft/OWNER_KEY"],
  ])("allows the sign-in key of %s", (sub, expected) => {
    expect(pick(sub)).toBe(expected);
  });

  // The third column is the top popup match, which the first version filled.
  it.each([
    ["www", "DATABASE_URL"],
    ["brand-new-app", "DATABASE_URL"],
    ["", "DATABASE_URL"],
    ["eatwhat", "GEMINI_API_KEY"],
    ["forex", "AI_GATEWAY_API_KEY"],
    ["wkll", "NEON_API_KEY"],
    ["immich", "IMMICH_API_KEY"],
  ])("refuses '%s', although the popup still suggests %s", (sub, suggested) => {
    expect(rankVaultKeys(vault, { hostname: host(sub) })[0]).toMatchObject({
      matched: true,
      item: { name: suggested },
    });
    expect(pick(sub)).toBeNull();
    expect(pickAutofillKeys(vault, { hostname: host(sub) })).toEqual([]);
  });

  it.each([
    "LINEAR_API_KEY",
    "API_KEY",
    "DATABASE_URL",
    "REDIS_URI",
    "OWNER_KEY_SHA256",
    "PASSWORD_HASH",
    "SESSION_SECRET",
    "WEBHOOK_TOKEN",
    "SIGNING_KEY",
    "CREATE_TOKEN",
    "ACCESS_TOKEN",
    "DB_PASSWORD",
    "SMTP_PASSWORD",
    "GITHUB_PASSWORD",
    "AWS_SECRET_ACCESS_KEY",
    "SIGNING_ACCESS_KEY",
  ])("never fills %s, even as the only key of the app", (name) => {
    expect(pick("crm", [key(`apps/crm/${name}`)])).toBeNull();
  });

  it.each(["OWNER_KEY", "CRM_OWNER_KEY", "PASSWORD", "ADMIN_PASSWORD", "PASSCODE", "ADMIN_TOKEN", "LOGIN_KEY"])(
    "accepts %s in the app's own folder",
    (name) => {
      expect(pick("crm", [key(`apps/crm/${name}`)])).toBe(`apps/crm/${name}`);
    },
  );

  it("refuses a tie between two sign-in keys, but not a tie with an ineligible key", () => {
    expect(pick("crm", ["apps/crm/OWNER_KEY", "apps/crm/ADMIN_PASSWORD"].map(key))).toBeNull();
    expect(pick("crm", ["apps/crm/OWNER_KEY", "apps/crm/LINEAR_API_KEY"].map(key))).toBe("apps/crm/OWNER_KEY");
  });

  it("needs a folder that belongs to the host, not a shared word, a machine name or a mention", () => {
    expect(pick("apps", [key("apps/crm/OWNER_KEY")])).toBeNull();
    expect(pick("mba-ny", [key("board/hosts/mba-ny/OWNER_KEY")])).toBeNull();
    expect(pick("open", [key("artifacts/open-artifacts/OWNER_KEY")])).toBeNull();
    expect(pick("owner", [key("finance/pft/OWNER_KEY")])).toBeNull();
    expect(pick("crm", [{ ...key("finance/pft/OWNER_KEY"), description: "also used by crm" }])).toBeNull();
    expect(pick("www", [key("apps/nicholasyan-site/OWNER_KEY")])).toBeNull();
  });

  it("allows any key the user pinned for the host", () => {
    const pinned = toVaultKeyId(key("apps/immich/IMMICH_API_KEY"));
    expect(pick("immich", vault, pinned)).toBe("apps/immich/IMMICH_API_KEY");
    expect(pick("immich", vault, "personal\0gone\0KEY")).toBeNull();
  });

  it("adds only the username or email of the group, never its other secrets", () => {
    const keys = ["ADMIN_EMAIL", "ADMIN_PASSWORD", "ADMIN_API_KEY", "ADMIN_ACCESS_TOKEN"].map((n) =>
      key(`apps/crm/${n}`),
    );
    const names = pickAutofillKeys(keys, { hostname: host("crm") }).map((item) => item.name);
    expect(names).toEqual(["ADMIN_PASSWORD", "ADMIN_EMAIL"]);
  });
});
