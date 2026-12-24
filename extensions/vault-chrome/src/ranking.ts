import type { VaultKeyMetadata } from "./types.ts";

import { KNOWN_DOMAINS, matchAllowedDomain, normalizeDomainPattern } from "./domains.ts";
import { toVaultKeyId } from "./types.ts";

export interface RankedVaultKey {
  item: VaultKeyMetadata;
  keyId: string;
  score: number;
  pinned: boolean;
  matched: boolean;
}

/**
 * Subdomain -> Vault folder/key aliases for common Nicholas-hosted apps.
 * Matching still works automatically for arbitrary subdomains via direct token matching.
 */
const SUBDOMAIN_ALIASES: Readonly<Record<string, readonly string[]>> = {
  "kpi": ["kpi", "kpi-wall"],
  "finance": ["finance", "pft", "personal-finance-tracker"],
  "board": ["board", "gambi-board", "gambo"],
  "artifacts": ["artifacts", "open-artifacts"],
  "open-connector": ["open-connector", "connector"],
  "connector": ["open-connector", "connector"],
  "llm": ["llm", "llm-nypc", "llama"],
  "immich": ["immich", "immich-nypc"],
  "photos": ["immich", "immich-nypc"],
  "tower": ["app-tower", "tower"],
  "app-tower": ["app-tower", "tower"],
  "forex": ["forex", "forex-leverager"],
  "eatwhat": ["eatwhat"],
  "wkll": ["wkll"],
  // Both sit behind the shared auth-gate. Listing the app folder too would tie its old password with OWNER_KEY.
  "alpha": ["alpha", "open-artifacts"],
  "toon": ["toon", "open-artifacts"],
};

const GENERIC_SUBDOMAINS = new Set(["www", "app", "web", "prod", "dev", "staging", "local"]);

/** Extract ordered search tokens from a tab hostname (primary subdomain first). */
export function extractHostTokens(hostname: string | null): {
  primaryTokens: string[];
  secondaryTokens: string[];
} {
  if (!hostname) {
    return { primaryTokens: [], secondaryTokens: [] };
  }
  const clean = hostname.trim().toLowerCase().replace(/\.+$/, "");
  if (!clean || clean === "localhost" || /^\d+\.\d+\.\d+\.\d+$/.test(clean)) {
    return { primaryTokens: [], secondaryTokens: [] };
  }

  // On a known site only its own tokens count: `cloud` in `console.cloud.google.com` must not match `cloud/aws`.
  const known = KNOWN_DOMAINS.find((site) => matchAllowedDomain(clean, site.patterns) !== null);
  if (known) {
    return { primaryTokens: [...known.tokens], secondaryTokens: [] };
  }

  const labels = clean.split(".").filter(Boolean);
  const primarySet = new Set<string>();
  const secondarySet = new Set<string>();

  if (labels.length >= 3) {
    const subdomainLabels = labels.slice(0, -2);
    for (const label of subdomainLabels) {
      if (GENERIC_SUBDOMAINS.has(label)) {
        continue;
      }
      primarySet.add(label);
      const aliases = SUBDOMAIN_ALIASES[label];
      if (aliases) {
        for (const alias of aliases) {
          primarySet.add(alias);
        }
      }
      for (const part of splitTokens(label)) {
        if (part.length >= 2 && !GENERIC_SUBDOMAINS.has(part)) {
          secondarySet.add(part);
        }
      }
    }
  } else if (labels.length === 2) {
    const rootLabel = labels[0];
    if (rootLabel) {
      primarySet.add(rootLabel);
      primarySet.add(clean.replaceAll(".", "-"));
    }
  }

  // Secondary context: the registrable domain and its slug (e.g. `neon` and `neon-tech` for `console.neon.tech`).
  if (labels.length >= 2) {
    secondarySet.add(labels[labels.length - 2]);
    const registrableSlug = `${labels[labels.length - 2]}-${labels[labels.length - 1]}`;
    secondarySet.add(registrableSlug);
  }

  for (const token of primarySet) {
    secondarySet.delete(token);
  }

  return {
    primaryTokens: [...primarySet],
    secondaryTokens: [...secondarySet],
  };
}

/**
 * Score and sort Vault keys for the current hostname, pinned default, and live search query.
 */
export function rankVaultKeys(
  keys: readonly VaultKeyMetadata[],
  options: {
    hostname: string | null;
    pinnedKeyId?: string | null;
    query?: string;
  },
): RankedVaultKey[] {
  const { primaryTokens, secondaryTokens } = extractHostTokens(options.hostname);
  const queryTokens = normalizeSearchTokens(options.query ?? "");
  const pinnedKeyId = options.pinnedKeyId ?? null;

  const ranked: RankedVaultKey[] = [];
  for (const item of keys) {
    const keyId = toVaultKeyId(item);
    const pinned = pinnedKeyId !== null && keyId === pinnedKeyId;

    if (queryTokens.length > 0 && !matchesQuery(item, queryTokens)) {
      continue;
    }

    const domainScore = scoreKeyForDomain(item, options.hostname, primaryTokens, secondaryTokens);
    const searchBonus = queryTokens.length > 0 ? scoreQueryMatch(item, queryTokens) : 0;
    const score = (pinned ? 1000 : 0) + domainScore + searchBonus;

    ranked.push({
      item,
      keyId,
      score,
      pinned,
      matched: pinned || domainScore > 0,
    });
  }

  ranked.sort((a, b) => {
    if (b.score !== a.score) {
      return b.score - a.score;
    }
    const folderCmp = a.item.folder.localeCompare(b.item.folder);
    if (folderCmp !== 0) {
      return folderCmp;
    }
    return a.item.name.localeCompare(b.item.name);
  });

  return ranked;
}

function scoreKeyForDomain(
  item: VaultKeyMetadata,
  hostname: string | null,
  primaryTokens: readonly string[],
  secondaryTokens: readonly string[],
): number {
  if (primaryTokens.length === 0 && secondaryTokens.length === 0) {
    return 0;
  }

  const folderLower = item.folder.toLowerCase();
  const folderSegments = folderLower.split("/").filter(Boolean);
  const folderSubtokens = new Set(folderSegments.flatMap((segment) => splitTokens(segment)));
  const nameLower = item.name.toLowerCase();
  const nameTokens = new Set(splitTokens(nameLower));
  const descLower = (item.description ?? "").toLowerCase();

  // Domain metadata stored on the item is the strongest signal.
  const storedHost = item.rotation_url ? normalizeDomainPattern(item.rotation_url) : null;
  const storedMatch =
    (storedHost !== null && matchAllowedDomain(hostname ?? "", [storedHost]) !== null) ||
    primaryTokens.includes(item.key_provider?.toLowerCase() ?? "");
  let score = storedMatch ? 200 : 0;

  for (const token of primaryTokens) {
    if (folderSegments.includes(token)) {
      score = Math.max(score, 180);
    } else if (folderSegments.some((segment) => segment.startsWith(`${token}-`) || segment.endsWith(`-${token}`))) {
      score = Math.max(score, 150);
    } else if (folderSubtokens.has(token)) {
      score = Math.max(score, 130);
    } else if (nameLower.includes(token) && token.length >= 3) {
      score = Math.max(score, 95);
    } else if (descLower.includes(token) && token.length >= 3) {
      score = Math.max(score, 60);
    }
  }

  if (score === 0) {
    for (const token of secondaryTokens) {
      if (folderSegments.includes(token)) {
        score = Math.max(score, 85);
      } else if (folderSubtokens.has(token) && token.length >= 4) {
        score = Math.max(score, 55);
      } else if (nameTokens.has(token) && token.length >= 4) {
        score = Math.max(score, 45);
      }
    }
  }

  if (score === 0) {
    return 0;
  }

  // Within a matched app/folder, prefer login/owner/auth keys over webhooks, hashes, or DB internals.
  if (/(owner_key|api_key|access_token|wall_token|connector_token|auth_token|password)$/.test(nameLower)) {
    score += 25;
  } else if (/(token|key|secret|pass)/.test(nameLower)) {
    score += 10;
  }

  if (/(sha256|webhook|ingest|refresh_token|database_url|db_password|tunnel_credentials|cron_secret)/.test(nameLower)) {
    score -= 22;
  }

  // Prefer shared/canonical folder or local primary Mac (`mba-ny`) over remote host-specific entries on ties.
  if (!folderSegments.includes("hosts")) {
    score += 8;
  } else if (folderSegments.includes("mba-ny")) {
    score += 5;
  }

  return Math.max(1, score);
}

function matchesQuery(item: VaultKeyMetadata, queryTokens: readonly string[]): boolean {
  const haystack = `${item.name} ${item.folder} ${item.scope} ${item.description ?? ""} ${item.hint}`.toLowerCase();
  return queryTokens.every((token) => haystack.includes(token));
}

function scoreQueryMatch(item: VaultKeyMetadata, queryTokens: readonly string[]): number {
  const nameLower = item.name.toLowerCase();
  const folderLower = item.folder.toLowerCase();
  let bonus = 0;
  for (const token of queryTokens) {
    if (nameLower === token) {
      bonus += 80;
    } else if (nameLower.startsWith(token)) {
      bonus += 40;
    } else if (nameLower.includes(token)) {
      bonus += 25;
    } else if (folderLower.includes(token)) {
      bonus += 15;
    }
  }
  return bonus;
}

function normalizeSearchTokens(query: string): string[] {
  return query.trim().toLowerCase().split(/\s+/).filter(Boolean);
}

function splitTokens(value: string): string[] {
  return value.split(/[^a-z0-9]+/i).filter(Boolean);
}
