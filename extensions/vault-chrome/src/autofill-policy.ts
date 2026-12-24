import type { RankedVaultKey } from "./ranking.ts";
import type { VaultKeyMetadata } from "./types.ts";

import { buildCredentialGroups, indexGroupsByKeyId } from "./groups.ts";
import { extractHostTokens, rankVaultKeys } from "./ranking.ts";

export interface AutofillPolicyOptions {
  hostname: string;
  pinnedKeyId?: string | null;
}

const signInName = /^(?:(.+)[_:])?(?:OWNER_KEY|PASSWORD|PASSCODE|ADMIN_TOKEN|ACCESS_KEY|LOGIN_KEY)$/i;
const identityName = /(?:e?mail|user_?name|user_id|user|login)$/i;
/** Words that may stand before a sign-in name, next to the host's own. So `DB_PASSWORD` and `AWS_SECRET_ACCESS_KEY` fail. */
const signInWords = ["owner", "admin", "login", "basic", "auth"];
/** Top folders that hold many unrelated apps. A host called `apps` owns none of them. */
const sharedFolders = new Set(["apps", "cli", "cloud", "infra", "misc"]);

/**
 * The one key that may be filled with no user action, or `null`. Much stricter than `matched`, which only means
 * "worth showing in the popup". A key pinned for the host is the user's own choice and always passes.
 * Otherwise the key must belong to this host by name, be named like a sign-in key, and have no equal.
 */
export function pickAutofillCandidate(
  keys: readonly VaultKeyMetadata[],
  options: AutofillPolicyOptions,
): RankedVaultKey | null {
  const ranked = rankVaultKeys(keys, options);
  if (ranked[0]?.pinned) {
    return ranked[0];
  }
  // Secondary tokens are left out: `nicholasyan` belongs to every one of our hosts.
  const hostTokens = extractHostTokens(options.hostname).primaryTokens;
  const [first, second] = ranked.filter(({ item }) => isHostSignInKey(item, hostTokens));
  return first && first.score !== second?.score ? first : null;
}

/** The candidate, plus the username or email of its group. Never another secret from that group. */
export function pickAutofillKeys(
  keys: readonly VaultKeyMetadata[],
  options: AutofillPolicyOptions,
): VaultKeyMetadata[] {
  const candidate = pickAutofillCandidate(keys, options);
  if (!candidate) {
    return [];
  }
  const members = indexGroupsByKeyId(buildCredentialGroups(keys)).get(candidate.keyId)?.members ?? [];
  return [candidate.item, ...members.filter((item) => item !== candidate.item && identityName.test(item.name))];
}

function isHostSignInKey(item: VaultKeyMetadata, hostTokens: readonly string[]): boolean {
  const match = signInName.exec(item.name);
  if (!match) {
    return false;
  }
  const hostWords = hostTokens.flatMap((token) => token.split("-"));
  const prefixWords = (match[1] ?? "")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  if (!prefixWords.every((word) => signInWords.includes(word) || hostWords.includes(word))) {
    return false;
  }
  // `board/hosts/mba-ny` belongs to `board`, not to a site called `mba-ny`.
  const [appFolder] = item.folder.toLowerCase().split("/hosts/");
  return appFolder.split("/").some((segment) => hostTokens.includes(segment) && !sharedFolders.has(segment));
}
