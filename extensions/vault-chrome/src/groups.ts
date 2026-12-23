import type { VaultKeyMetadata } from "./types.ts";

import { toVaultKeyId } from "./types.ts";

export interface CredentialGroup {
  id: string;
  /** Display name: the shared key prefix (`OWNER`), or the folder when the keys have no prefix. */
  name: string;
  folder: string;
  members: VaultKeyMetadata[];
  /** Member labels in `members` order, such as `Email` and `Password`. Never values. */
  roles: string[];
}

/** Automatic grouping needs one of each: who you are, and what proves it. */
const identityRoles = "E?MAIL|USER_?NAME|USER_ID|USER|LOGIN|ACCOUNT_ID|ACCOUNT_SID|ACCOUNT";
const secretRoles = "PASSWORD|PASSCODE|PASSPHRASE|API_KEY|API_TOKEN|ACCESS_TOKEN|AUTH_TOKEN|TOKEN";
const extraRoles =
  "(?:ORG|ORGANIZATION|TENANT|WORKSPACE|TEAM|COMPANY)(?:_(?:ID|SLUG|NAME))?|SUBDOMAIN|REGION|PROJECT_(?:ID|REF)";
const identityPattern = new RegExp(`^(?:${identityRoles})$`, "i");
const secretPattern = new RegExp(`^(?:${secretRoles})$`, "i");
const memberPattern = new RegExp(`^(?:(.+?)_)??(${identityRoles}|${secretRoles}|${extraRoles})$`, "i");
const roleOrder = [identityPattern, /^PASS/i, secretPattern];

/**
 * Derive credential groups from key names within one scope and folder.
 *
 * - Explicit: `owner:REGION` and `owner:PASSWORD` form the group `owner`, whatever the names are.
 * - Automatic: keys that share a prefix and end in a login role, such as `OWNER_EMAIL` + `OWNER_PASSWORD`
 *   (+ `OWNER_ORG_SLUG`). At least one identity and one secret are required, so unrelated API keys stay alone.
 */
export function buildCredentialGroups(keys: readonly VaultKeyMetadata[]): CredentialGroup[] {
  const buckets = new Map<
    string,
    { name: string; explicit: boolean; entries: { item: VaultKeyMetadata; role: string }[] }
  >();
  for (const item of keys) {
    const colon = item.name.indexOf(":");
    const explicit = colon > 0 && colon < item.name.length - 1;
    const match = explicit ? null : memberPattern.exec(item.name);
    if (!explicit && !match) {
      continue;
    }
    const prefix = explicit ? item.name.slice(0, colon) : (match![1] ?? "");
    const role = explicit ? item.name.slice(colon + 1) : match![2];
    const id = [item.scope, item.folder, explicit ? "explicit" : "auto", prefix].join("\0");
    const bucket = buckets.get(id) ?? { name: prefix || item.folder || item.scope, explicit, entries: [] };
    bucket.entries.push({ item, role });
    buckets.set(id, bucket);
  }

  const groups: CredentialGroup[] = [];
  for (const [id, { name, explicit, entries }] of buckets) {
    const has = (pattern: RegExp): boolean => entries.some(({ role }) => pattern.test(role));
    if (entries.length < 2 || (!explicit && !(has(identityPattern) && has(secretPattern)))) {
      continue;
    }
    const rank = (role: string): number => {
      const index = roleOrder.findIndex((pattern) => pattern.test(role));
      return index < 0 ? roleOrder.length : index;
    };
    entries.sort((a, b) => rank(a.role) - rank(b.role) || a.item.name.localeCompare(b.item.name));
    groups.push({
      id,
      name,
      folder: entries[0].item.folder,
      members: entries.map(({ item }) => item),
      roles: entries.map(({ role }) => formatRole(role)),
    });
  }
  return groups;
}

/** Index groups by member key ID so the popup can swap a ranked key for its whole group. */
export function indexGroupsByKeyId(groups: readonly CredentialGroup[]): Map<string, CredentialGroup> {
  return new Map(groups.flatMap((group) => group.members.map((item) => [toVaultKeyId(item), group] as const)));
}

function formatRole(role: string): string {
  const words = role.toLowerCase().replaceAll(/[^a-z0-9]+/g, " ");
  return (words.charAt(0).toUpperCase() + words.slice(1)).replaceAll(/\b(id|sid|api)\b/gi, (word) =>
    word.toUpperCase(),
  );
}
