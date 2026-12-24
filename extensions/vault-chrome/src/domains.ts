export const DEFAULT_VAULT_ORIGIN = "https://open-connector.nicholasyan.site";

export interface KnownDomain {
  patterns: readonly string[];
  /** Vault folder / key-name tokens that belong to this site. */
  tokens: readonly string[];
}

/**
 * Third-party sites allowed by default, with the Vault names that belong to them.
 * List only hosts the vendor controls: never deployment or user-content hosts (`vercel.app`, `supabase.co`,
 * `github.io`, `sites.google.com`), nor `buy.stripe.com` / `checkout.stripe.com`, where merchants define fields.
 */
export const KNOWN_DOMAINS: readonly KnownDomain[] = [
  { patterns: ["*.github.com"], tokens: ["github"] },
  { patterns: ["*.gitlab.com"], tokens: ["gitlab", "glab"] },
  { patterns: ["*.linear.app"], tokens: ["linear"] },
  { patterns: ["*.supabase.com"], tokens: ["supabase"] },
  { patterns: ["*.vercel.com"], tokens: ["vercel"] },
  { patterns: ["stripe.com", "dashboard.stripe.com"], tokens: ["stripe"] },
  { patterns: ["console.cloud.google.com"], tokens: ["google", "gcp"] },
];

export const DEFAULT_ALLOWED_DOMAINS: readonly string[] = [
  "*.nicholasyan.site",
  ...KNOWN_DOMAINS.flatMap((site) => site.patterns),
];
export const DEFAULT_CLIPBOARD_CLEAR_SECONDS = 30;

const hostnameLabelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const ipv4Pattern = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export interface ParsedTabLocation {
  hostname: string;
  protocol: "https:" | "http:";
  origin: string;
}

/**
 * Normalize and validate a user-entered domain allowlist rule.
 * Accepts exact hosts (`kpi.nicholasyan.site`, `localhost`, `127.0.0.1`) and
 * subdomain wildcards with at least two suffix labels (`*.nicholasyan.site`, `*.datax.io`, `*.ts.net`).
 * Rejects overbroad wildcards (`*`, `*.*`, `*.com`, `*.site`) and invalid hostnames.
 */
export function normalizeDomainPattern(raw: string): string | null {
  let candidate = raw.trim().toLowerCase();
  if (!candidate) {
    return null;
  }

  // Allow pasting a full URL such as `https://kpi.nicholasyan.site/login`.
  if (candidate.includes("://")) {
    try {
      const parsed = new URL(candidate);
      candidate = parsed.hostname.toLowerCase();
    } catch {
      return null;
    }
  } else {
    // Strip path/query/hash and optional port when entered as `host:port/path`.
    candidate = candidate.split(/[/?#]/, 1)[0] ?? "";
    const colonIndex = candidate.indexOf(":");
    if (colonIndex >= 0) {
      candidate = candidate.slice(0, colonIndex);
    }
  }

  candidate = candidate.replace(/\.+$/, "");
  if (!candidate || candidate.length > 253) {
    return null;
  }

  if (candidate.startsWith("*.")) {
    const suffix = candidate.slice(2);
    if (!suffix || suffix.includes("*") || isValidIpv4(suffix)) {
      return null;
    }
    const labels = suffix.split(".");
    if (labels.length < 2) {
      return null;
    }
    if (!labels.every((label) => hostnameLabelPattern.test(label))) {
      return null;
    }
    return `*.${suffix}`;
  }

  if (candidate.includes("*")) {
    return null;
  }

  if (candidate === "localhost" || isValidIpv4(candidate)) {
    return candidate;
  }

  const labels = candidate.split(".");
  if (labels.length < 2 || !labels.every((label) => hostnameLabelPattern.test(label))) {
    return null;
  }
  return candidate;
}

/**
 * Parse a browser tab URL into a fillable location.
 * Permits `https:` on any valid host, and `http:` strictly on loopback (`localhost`, `*.localhost`, `127.0.0.1`).
 * Refuses browser-internal schemes (`chrome:`, `about:`, `file:`, `chrome-extension:`) and public `http:`.
 */
export function parseTabLocation(rawUrl: string | undefined): ParsedTabLocation | null {
  if (!rawUrl) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  if (!hostname) {
    return null;
  }

  if (parsed.protocol === "https:") {
    return { hostname, protocol: "https:", origin: parsed.origin };
  }

  if (parsed.protocol === "http:" && isLoopbackHost(hostname)) {
    return { hostname, protocol: "http:", origin: parsed.origin };
  }

  return null;
}

/**
 * Return the first allowlist pattern matching `hostname`, or `null` when blocked.
 * A wildcard `*.nicholasyan.site` matches both subdomains (`kpi.nicholasyan.site`, `a.b.nicholasyan.site`)
 * and the apex domain (`nicholasyan.site`), with strict dot-boundary checks.
 * An exact rule treats `www.example.com` and `example.com` as the same site.
 */
export function matchAllowedDomain(hostname: string, patterns: readonly string[]): string | null {
  const normalizedHost = hostname.trim().toLowerCase().replace(/\.+$/, "");
  if (!normalizedHost) {
    return null;
  }

  for (const rawPattern of patterns) {
    const pattern = normalizeDomainPattern(rawPattern);
    if (!pattern) {
      continue;
    }
    if (pattern.startsWith("*.")) {
      const suffix = pattern.slice(2);
      if (normalizedHost === suffix || normalizedHost.endsWith(`.${suffix}`)) {
        return pattern;
      }
      continue;
    }
    if (stripWww(normalizedHost) === stripWww(pattern)) {
      return pattern;
    }
  }
  return null;
}

/** Page-load autofill boundary, fixed in code: HTTPS on `nicholasyan.site` or a subdomain, whatever the allowlist says. */
export function isAutofillUrl(rawUrl: string | undefined): rawUrl is string {
  if (!rawUrl || !URL.canParse(rawUrl)) {
    return false;
  }
  const { protocol, hostname } = new URL(rawUrl);
  return protocol === "https:" && (hostname === "nicholasyan.site" || hostname.endsWith(".nicholasyan.site"));
}

/** Normalize a configured Vault origin URL (`https://...` or loopback `http://...`). */
export function normalizeVaultOrigin(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password) {
    return null;
  }
  if (parsed.protocol === "https:") {
    return parsed.origin;
  }
  if (parsed.protocol === "http:" && isLoopbackHost(parsed.hostname.toLowerCase())) {
    return parsed.origin;
  }
  return null;
}

/** Deduplicate and normalize a list of allowlist patterns while preserving order. */
export function sanitizeAllowedDomains(patterns: readonly string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const entry of patterns) {
    const normalized = normalizeDomainPattern(entry);
    if (!normalized || seen.has(normalized)) {
      continue;
    }
    seen.add(normalized);
    result.push(normalized);
  }
  return result;
}

function stripWww(hostname: string): string {
  return hostname.replace(/^www\./, "");
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname.endsWith(".localhost");
}

function isValidIpv4(value: string): boolean {
  if (!ipv4Pattern.test(value)) {
    return false;
  }
  return value.split(".").every((part) => {
    const num = Number(part);
    return Number.isInteger(num) && num >= 0 && num <= 255;
  });
}
