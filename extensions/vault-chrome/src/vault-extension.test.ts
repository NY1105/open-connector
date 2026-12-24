import type { ChromeStorageArea } from "./chrome-types.ts";
import type { VaultKeyMetadata } from "./types.ts";

import { describe, expect, it, vi } from "vitest";
import { injectedFillFields } from "./dom-filler.ts";
import {
  DEFAULT_ALLOWED_DOMAINS,
  matchAllowedDomain,
  normalizeDomainPattern,
  normalizeVaultOrigin,
  parseTabLocation,
  sanitizeAllowedDomains,
} from "./domains.ts";
import { buildCredentialGroups } from "./groups.ts";
import { extractHostTokens, rankVaultKeys } from "./ranking.ts";
import {
  clearSessionToken,
  detectTokenAuthMode,
  loadSessionToken,
  loadSettings,
  saveSessionToken,
  saveSettings,
  SYNC_SETTINGS_KEY,
  togglePinnedKey,
} from "./storage.ts";
import { toVaultKeyId } from "./types.ts";
import { listVaultKeys, revealVaultSecret } from "./vault-client.ts";

function createMemoryStorageArea(): { area: ChromeStorageArea; data: Map<string, unknown> } {
  const data = new Map<string, unknown>();
  const area: ChromeStorageArea = {
    async get(keys) {
      if (keys === undefined || keys === null) {
        return Object.fromEntries(data.entries());
      }
      if (typeof keys === "string") {
        return data.has(keys) ? { [keys]: data.get(keys) } : {};
      }
      if (Array.isArray(keys)) {
        const out: Record<string, unknown> = {};
        for (const k of keys) {
          if (data.has(k)) out[k] = data.get(k);
        }
        return out;
      }
      const out: Record<string, unknown> = {};
      for (const [k, fallback] of Object.entries(keys)) {
        out[k] = data.has(k) ? data.get(k) : fallback;
      }
      return out;
    },
    async set(items) {
      for (const [k, v] of Object.entries(items)) {
        data.set(k, structuredClone(v));
      }
    },
    async remove(keys) {
      for (const k of Array.isArray(keys) ? keys : [keys]) {
        data.delete(k);
      }
    },
    async clear() {
      data.clear();
    },
  };
  return { area, data };
}

describe("domain allowlist & URL parsing", () => {
  it("normalizes valid domain patterns and rejects overbroad wildcards", () => {
    expect(normalizeDomainPattern("*.nicholasyan.site")).toBe("*.nicholasyan.site");
    expect(normalizeDomainPattern("  KPI.NICHOLASYAN.SITE. ")).toBe("kpi.nicholasyan.site");
    expect(normalizeDomainPattern("https://board.nicholasyan.site/login?x=1")).toBe("board.nicholasyan.site");
    expect(normalizeDomainPattern("*.datax.io")).toBe("*.datax.io");
    expect(normalizeDomainPattern("*.ts.net")).toBe("*.ts.net");
    expect(normalizeDomainPattern("localhost:3000/app")).toBe("localhost");
    expect(normalizeDomainPattern("127.0.0.1:8787")).toBe("127.0.0.1");

    // Overbroad / invalid patterns must be rejected.
    expect(normalizeDomainPattern("*")).toBeNull();
    expect(normalizeDomainPattern("*.*")).toBeNull();
    expect(normalizeDomainPattern("*.com")).toBeNull();
    expect(normalizeDomainPattern("*.site")).toBeNull();
    expect(normalizeDomainPattern("foo.*.example.com")).toBeNull();
    expect(normalizeDomainPattern("*.127.0.0.1")).toBeNull();
    expect(normalizeDomainPattern("")).toBeNull();
  });

  it("enforces strict dot-boundary allowlist matching", () => {
    expect(matchAllowedDomain("kpi.nicholasyan.site", DEFAULT_ALLOWED_DOMAINS)).toBe("*.nicholasyan.site");
    expect(matchAllowedDomain("a.b.nicholasyan.site", DEFAULT_ALLOWED_DOMAINS)).toBe("*.nicholasyan.site");
    expect(matchAllowedDomain("nicholasyan.site", DEFAULT_ALLOWED_DOMAINS)).toBe("*.nicholasyan.site");

    // Spoofing attempts must never match.
    expect(matchAllowedDomain("evilnicholasyan.site", DEFAULT_ALLOWED_DOMAINS)).toBeNull();
    expect(matchAllowedDomain("nicholasyan.site.evil.com", DEFAULT_ALLOWED_DOMAINS)).toBeNull();
    expect(matchAllowedDomain("example.com", DEFAULT_ALLOWED_DOMAINS)).toBeNull();

    const custom = sanitizeAllowedDomains(["*.nicholasyan.site", "*.datax.io", "localhost", "*.ts.net"]);
    expect(matchAllowedDomain("console.datax.io", custom)).toBe("*.datax.io");
    expect(matchAllowedDomain("localhost", custom)).toBe("localhost");
    expect(matchAllowedDomain("mba.tailnet.ts.net", custom)).toBe("*.ts.net");
    expect(matchAllowedDomain("github.com", custom)).toBeNull();
  });

  it.each([
    ["github.com", "*.github.com"],
    ["www.github.com", "*.github.com"],
    ["gitlab.com", "*.gitlab.com"],
    ["linear.app", "*.linear.app"],
    ["supabase.com", "*.supabase.com"],
    ["vercel.com", "*.vercel.com"],
    ["www.stripe.com", "stripe.com"],
    ["dashboard.stripe.com", "dashboard.stripe.com"],
    ["console.cloud.google.com", "console.cloud.google.com"],
  ])("allows the known site %s by default", (host, rule) => {
    expect(matchAllowedDomain(host, DEFAULT_ALLOWED_DOMAINS)).toBe(rule);
  });

  it.each([
    "notgithub.com",
    "github.com.evil.com",
    "evil-stripe.com",
    "stripe.com.evil.com",
    "dashboard-stripe.com",
    "github.io",
    "attacker.vercel.app",
    "attacker.supabase.co",
    "sites.google.com",
    "buy.stripe.com",
    "wwwstripe.com",
    "xn--gthub-n4a.com",
  ])("never allows the lookalike or user-content host %s", (host) => {
    expect(matchAllowedDomain(host, DEFAULT_ALLOWED_DOMAINS)).toBeNull();
  });

  it("treats www and apex as the same site for exact rules only", () => {
    expect(matchAllowedDomain("www.example.com", ["example.com"])).toBe("example.com");
    expect(matchAllowedDomain("example.com", ["www.example.com"])).toBe("www.example.com");
    expect(matchAllowedDomain("login.example.com", ["example.com"])).toBeNull();
  });

  it("allows https tabs and loopback http only; rejects public http and browser schemes", () => {
    expect(parseTabLocation("https://kpi.nicholasyan.site/login")).toEqual({
      hostname: "kpi.nicholasyan.site",
      protocol: "https:",
      origin: "https://kpi.nicholasyan.site",
    });
    expect(parseTabLocation("http://localhost:5173/settings")?.hostname).toBe("localhost");
    expect(parseTabLocation("http://127.0.0.1:8787/")?.hostname).toBe("127.0.0.1");

    expect(parseTabLocation("http://kpi.nicholasyan.site/login")).toBeNull();
    expect(parseTabLocation("chrome://extensions")).toBeNull();
    expect(parseTabLocation("chrome-extension://abcdef/popup.html")).toBeNull();
    expect(parseTabLocation("file:///etc/passwd")).toBeNull();
    expect(parseTabLocation("about:blank")).toBeNull();
  });

  it("validates Vault server origins cleanly", () => {
    expect(normalizeVaultOrigin("https://open-connector.nicholasyan.site/vault")).toBe(
      "https://open-connector.nicholasyan.site",
    );
    expect(normalizeVaultOrigin("open-connector.nicholasyan.site")).toBe("https://open-connector.nicholasyan.site");
    expect(normalizeVaultOrigin("http://127.0.0.1:3827/api")).toBe("http://127.0.0.1:3827");
    expect(normalizeVaultOrigin("http://open-connector.nicholasyan.site")).toBeNull();
    expect(normalizeVaultOrigin("https://user:pass@open-connector.nicholasyan.site")).toBeNull();
  });
});

describe("subdomain-to-Vault-folder ranking", () => {
  const sampleKeys: VaultKeyMetadata[] = [
    {
      name: "KPI_WALL_TOKEN",
      scope: "personal",
      folder: "apps/kpi-wall",
      provider: "cloudflare_vault",
      updated_at: "2026-12-18T12:00:00Z",
      hint: "••••KrKc",
    },
    {
      name: "INGEST_TOKEN",
      scope: "personal",
      folder: "finance/pft",
      provider: "cloudflare_vault",
      updated_at: "2026-12-17T06:00:00Z",
      hint: "••••4e3f",
    },
    {
      name: "OWNER_KEY",
      scope: "personal",
      folder: "finance/pft",
      provider: "cloudflare_vault",
      updated_at: "2026-12-17T06:00:00Z",
      hint: "••••wzxw",
    },
    {
      name: "GITLAB_WEBHOOK_SECRET",
      scope: "personal",
      folder: "board/hosts/mba-datax",
      provider: "cloudflare_vault",
      updated_at: "2026-12-17T06:00:00Z",
      hint: "••••2608",
    },
    {
      name: "OWNER_KEY_SHA256",
      scope: "personal",
      folder: "board/hosts/mba-datax",
      provider: "cloudflare_vault",
      updated_at: "2026-12-17T06:00:00Z",
      hint: "••••1486",
    },
    {
      name: "BOARD_OWNER_KEY",
      scope: "personal",
      folder: "board/hosts/mba-ny",
      provider: "cloudflare_vault",
      updated_at: "2026-12-17T06:00:00Z",
      hint: "••••0cmQ",
    },
    {
      name: "CREATE_TOKEN",
      scope: "personal",
      folder: "artifacts/open-artifacts",
      provider: "cloudflare_vault",
      updated_at: "2026-12-17T06:00:00Z",
      hint: "••••j3t4",
    },
    {
      name: "OWNER_KEY",
      scope: "personal",
      folder: "artifacts/open-artifacts",
      provider: "cloudflare_vault",
      updated_at: "2026-12-17T06:00:00Z",
      hint: "••••ZhGQ",
    },
    {
      name: "OPEN_CONNECTOR_TOKEN",
      scope: "personal",
      folder: "apps/open-connector/hosts/ny-pc",
      provider: "cloudflare_vault",
      updated_at: "2026-12-17T06:00:00Z",
      hint: "••••662g",
    },
    {
      name: "CLOUDFLARED_TUNNEL_CREDENTIALS",
      scope: "personal",
      folder: "apps/llm-nypc/prod",
      provider: "cloudflare_vault",
      updated_at: "2026-12-17T06:00:00Z",
      hint: "••••0000",
    },
    {
      name: "LLAMA_API_KEY",
      scope: "personal",
      folder: "apps/llm-nypc/prod",
      provider: "cloudflare_vault",
      updated_at: "2026-12-17T06:00:00Z",
      hint: "••••o_8Y",
    },
  ];

  it("ranks the right Vault folder and login key first for each nicholasyan.site subdomain", () => {
    expect(rankVaultKeys(sampleKeys, { hostname: "kpi.nicholasyan.site" })[0]?.item.name).toBe("KPI_WALL_TOKEN");

    const finance = rankVaultKeys(sampleKeys, { hostname: "finance.nicholasyan.site" });
    expect(finance[0]?.item).toMatchObject({ folder: "finance/pft", name: "OWNER_KEY" });
    expect(finance[1]?.item).toMatchObject({ folder: "finance/pft", name: "INGEST_TOKEN" });

    const board = rankVaultKeys(sampleKeys, { hostname: "board.nicholasyan.site" });
    expect(board[0]?.item).toMatchObject({ folder: "board/hosts/mba-ny", name: "BOARD_OWNER_KEY" });

    const artifacts = rankVaultKeys(sampleKeys, { hostname: "artifacts.nicholasyan.site" });
    expect(artifacts[0]?.item).toMatchObject({ folder: "artifacts/open-artifacts", name: "OWNER_KEY" });

    const oc = rankVaultKeys(sampleKeys, { hostname: "open-connector.nicholasyan.site" });
    expect(oc[0]?.item).toMatchObject({ name: "OPEN_CONNECTOR_TOKEN" });

    const llm = rankVaultKeys(sampleKeys, { hostname: "llm.nicholasyan.site" });
    expect(llm[0]?.item).toMatchObject({ folder: "apps/llm-nypc/prod", name: "LLAMA_API_KEY" });
  });

  it("always prioritizes a user-pinned key and supports live multi-token search", () => {
    const pinnedId = toVaultKeyId({ scope: "personal", folder: "finance/pft", name: "INGEST_TOKEN" });
    const ranked = rankVaultKeys(sampleKeys, { hostname: "kpi.nicholasyan.site", pinnedKeyId: pinnedId });
    expect(ranked[0]?.item.name).toBe("INGEST_TOKEN");
    expect(ranked[0]?.pinned).toBe(true);

    const searched = rankVaultKeys(sampleKeys, { hostname: "kpi.nicholasyan.site", query: "artifacts create" });
    expect(searched.map((entry) => entry.item.name)).toEqual(["CREATE_TOKEN"]);
  });

  it.each([
    ["dashboard.stripe.com", "STRIPE_LIVE_API_KEY"],
    ["www.github.com", "GITHUB_PAT"],
    ["gitlab.com", "GITLAB_TOKEN"],
    ["console.cloud.google.com", "GOOGLE_PLACES_API_KEY"],
    ["console.neon.tech", "ACCESS_TOKEN"],
    ["www.acme-billing.io", "PORTAL_CODE"],
  ])("matches only the keys that belong to %s", (hostname, expected) => {
    const base = { scope: "personal", provider: "cloudflare_vault", updated_at: "", hint: "••••" } as const;
    const keys: VaultKeyMetadata[] = [
      { ...base, folder: "cli/stripe", name: "STRIPE_LIVE_API_KEY" },
      { ...base, folder: "dev/github", name: "GITHUB_PAT" },
      { ...base, folder: "cli/glab", name: "GITLAB_TOKEN" },
      { ...base, folder: "cloud/aws", name: "AWS_SECRET_ACCESS_KEY" },
      { ...base, folder: "cloud/neon", name: "ACCESS_TOKEN" },
      { ...base, folder: "apps/eatwhat/local", name: "GOOGLE_PLACES_API_KEY" },
      { ...base, folder: "misc", name: "PORTAL_CODE", rotation_url: "https://acme-billing.io/keys" },
    ];
    const matched = rankVaultKeys(keys, { hostname }).filter((entry) => entry.matched);
    expect(matched.map((entry) => entry.item.name)).toEqual([expected]);
  });

  it("extracts primary subdomain tokens with alias expansion", () => {
    const tokens = extractHostTokens("finance.nicholasyan.site");
    expect(tokens.primaryTokens).toContain("finance");
    expect(tokens.primaryTokens).toContain("pft");
  });

  it.each([
    ["alpha.nicholasyan.site", ["alpha", "open-artifacts"], 183],
    ["toon.nicholasyan.site", ["toon", "open-artifacts"], 0],
  ])("ranks the shared auth-gate owner key above older app passwords on %s", (hostname, tokens, oldScore) => {
    expect(extractHostTokens(hostname).primaryTokens).toEqual(tokens);

    const base = { scope: "personal", provider: "cloudflare_vault", updated_at: "", hint: "••••" } as const;
    const app = hostname.startsWith("alpha.") ? "alpha-factory" : "toonflow";
    const keys: VaultKeyMetadata[] = [
      ...sampleKeys,
      { ...base, folder: `apps/${app}`, name: "BASIC_AUTH_PASSWORD" },
      { ...base, folder: "apps/auth-gate", name: "AUTH_KEY_SHA256" },
    ];
    const ranked = rankVaultKeys(keys, { hostname });
    const scoreOf = (name: string) => ranked.find((entry) => entry.item.name === name)?.score;
    expect(ranked[0]).toMatchObject({ item: { folder: "artifacts/open-artifacts", name: "OWNER_KEY" }, score: 213 });
    expect(scoreOf("BASIC_AUTH_PASSWORD")).toBe(oldScore);
    expect(scoreOf("AUTH_KEY_SHA256")).toBe(0);
  });
});

describe("zero-disk-secret storage guarantee", () => {
  it("never writes bearer tokens or unknown secret fields to persistent sync storage", async () => {
    const sync = createMemoryStorageArea();
    const session = createMemoryStorageArea();
    const backend = { sync: sync.area, session: session.area };

    await saveSettings(
      {
        allowedDomains: ["*.nicholasyan.site", "*.datax.io"],
        ...({ secretValue: "SHOULD_NEVER_BE_STORED" } as Record<string, unknown>),
      },
      backend,
    );

    await saveSessionToken("oct_ram_only_token_xyz", backend);

    // Persistent sync storage must contain ONLY whitelisted non-secret config.
    const serializedSync = JSON.stringify(Object.fromEntries(sync.data.entries()));
    expect(serializedSync).not.toContain("oct_ram_only_token_xyz");
    expect(serializedSync).not.toContain("SHOULD_NEVER_BE_STORED");
    expect(Object.keys(sync.data.get(SYNC_SETTINGS_KEY) as Record<string, unknown>).sort()).toEqual([
      "allowedDomains",
      "autofillOnLoad",
      "clipboardClearSeconds",
      "knownDomainsSeeded",
      "pinnedByHost",
      "vaultOrigin",
    ]);

    expect(await loadSessionToken(backend)).toBe("oct_ram_only_token_xyz");
    expect(detectTokenAuthMode("oct_ram_only_token_xyz")).toBe("runtime_bearer");
    expect(detectTokenAuthMode("admin_secret")).toBe("admin_bearer");
    expect(detectTokenAuthMode("")).toBe("cookie");

    await clearSessionToken(backend);
    expect(await loadSessionToken(backend)).toBe("");

    // Pinning toggles cleanly and stores only metadata key ID.
    const keyId = toVaultKeyId({ scope: "personal", folder: "apps/kpi-wall", name: "KPI_WALL_TOKEN" });
    const pinned = await togglePinnedKey("kpi.nicholasyan.site", keyId, backend);
    expect(pinned.pinnedByHost["kpi.nicholasyan.site"]).toBe(keyId);
    const unpinned = await togglePinnedKey("kpi.nicholasyan.site", keyId, backend);
    expect(unpinned.pinnedByHost["kpi.nicholasyan.site"]).toBeUndefined();
    expect((await loadSettings(backend)).allowedDomains).toEqual(["*.nicholasyan.site", "*.datax.io"]);
  });
});

describe("known-domain seeding", () => {
  it("adds known sites to settings saved by an older version, and lets the user remove them for good", async () => {
    const sync = createMemoryStorageArea();
    const backend = { sync: sync.area };
    sync.data.set(SYNC_SETTINGS_KEY, { allowedDomains: ["*.nicholasyan.site", "crm.example.com"] });

    const upgraded = await loadSettings(backend);
    expect(upgraded.allowedDomains).toEqual(expect.arrayContaining(["crm.example.com", "*.github.com"]));

    const withoutGithub = upgraded.allowedDomains.filter((pattern) => pattern !== "*.github.com");
    await saveSettings({ allowedDomains: withoutGithub }, backend);
    expect((await loadSettings(backend)).allowedDomains).toEqual(withoutGithub);
  });
});

describe("Vault API client auth & error classification", () => {
  it("uses session cookie with credentials:include by default and handles 401 and 428 biometric gates", async () => {
    const mockFetch = vi.fn<typeof fetch>();

    mockFetch.mockResolvedValueOnce(
      Response.json({
        items: [
          {
            name: "KPI_WALL_TOKEN",
            scope: "personal",
            folder: "apps/kpi-wall",
            provider: "cloudflare_vault",
            updated_at: "2026-12-18T00:00:00Z",
            hint: "••••KrKc",
          },
        ],
      }),
    );

    const listed = await listVaultKeys({
      vaultOrigin: "https://open-connector.nicholasyan.site",
      fetcher: mockFetch,
    });
    expect(listed.ok).toBe(true);
    expect(mockFetch).toHaveBeenCalledWith(
      "https://open-connector.nicholasyan.site/api/vault/keys",
      expect.objectContaining({ method: "GET", credentials: "include", cache: "no-store" }),
    );

    // 428 Touch ID unlock required on reveal.
    mockFetch.mockResolvedValueOnce(
      Response.json(
        { error: { code: "vault_biometric_required", message: "Verify with Touch ID / Face ID." } },
        { status: 428 },
      ),
    );
    const locked = await revealVaultSecret(
      { vaultOrigin: "https://open-connector.nicholasyan.site", fetcher: mockFetch },
      { scope: "personal", folder: "apps/kpi-wall", name: "KPI_WALL_TOKEN" },
    );
    expect(locked).toEqual({
      ok: false,
      code: "biometric_required",
      message: "Verify with Touch ID / Face ID.",
    });

    // 401 Sign in required.
    mockFetch.mockResolvedValueOnce(Response.json({ error: { code: "unauthorized" } }, { status: 401 }));
    const unauth = await listVaultKeys({
      vaultOrigin: "https://open-connector.nicholasyan.site",
      fetcher: mockFetch,
    });
    expect(unauth.ok).toBe(false);
    if (!unauth.ok) expect(unauth.code).toBe("auth_required");
  });

  it("routes scoped oct_ runtime tokens to /v1/actions/vault.* endpoints", async () => {
    const mockFetch = vi.fn<typeof fetch>();
    mockFetch.mockResolvedValueOnce(
      Response.json({
        ok: true,
        // `/v1/actions/*` returns the action output directly as `data`.
        data: {
          keys: [
            {
              name: "OWNER_KEY",
              scope: "personal",
              folder: "finance/pft",
              provider: "cloudflare_vault",
              updated_at: "2026-12-18T00:00:00Z",
              hint: "••••wzxw",
            },
          ],
        },
      }),
    );

    const listed = await listVaultKeys({
      vaultOrigin: "https://open-connector.nicholasyan.site",
      bearerToken: "oct_test_scoped_token",
      fetcher: mockFetch,
    });
    expect(listed.ok).toBe(true);
    if (listed.ok) {
      expect(listed.mode).toBe("runtime_bearer");
      expect(listed.keys).toHaveLength(1);
    }

    mockFetch.mockResolvedValueOnce(
      Response.json({
        ok: true,
        data: {
          name: "OWNER_KEY",
          scope: "personal",
          folder: "finance/pft",
          value: "test-secret-value-123",
          provider: "cloudflare_vault",
          updated_at: "2026-12-18T00:00:00Z",
          hint: "••••_123",
        },
      }),
    );
    const revealed = await revealVaultSecret(
      {
        vaultOrigin: "https://open-connector.nicholasyan.site",
        bearerToken: "oct_test_scoped_token",
        fetcher: mockFetch,
      },
      { scope: "personal", folder: "finance/pft", name: "OWNER_KEY" },
    );
    expect(revealed.ok).toBe(true);
    if (revealed.ok) {
      expect(revealed.secret.value).toBe("test-secret-value-123");
    }
  });
});

describe("DOM input detection and filling", () => {
  const origin = "https://kpi.nicholasyan.site";

  /** Stand-in for a DOM input. Real layout, React, shadow DOM and iframes are covered by the e2e script. */
  class FakeElement {
    tagName: string;
    type: string;
    disabled = false;
    readOnly = false;
    hidden = false;
    id = "";
    style: Record<string, string> = {};
    attrs: Record<string, string>;
    events: string[] = [];
    shadowRoot: FakeDocument | null = null;
    contentDocument: FakeDocument | null = null;
    ownerDocument: FakeDocument;
    private stored = "";

    constructor(doc: FakeDocument, tagName: string, attrs: Record<string, string> = {}) {
      this.ownerDocument = doc;
      this.tagName = tagName.toUpperCase();
      this.type = attrs.type ?? "text";
      this.attrs = attrs;
      doc.elements.push(this);
    }

    get value(): string {
      return this.stored;
    }

    set value(next: string) {
      this.stored = next;
    }

    getAttribute(name: string): string | null {
      return this.attrs[name] ?? null;
    }

    getBoundingClientRect() {
      return { width: 240, height: 36 };
    }

    getRootNode() {
      return this.ownerDocument;
    }

    focus() {
      this.ownerDocument.activeElement = this;
    }

    dispatchEvent(event: Event): boolean {
      this.events.push(event.type);
      return true;
    }

    closest() {
      return null;
    }
  }

  class FakeDocument {
    activeElement: FakeElement | null = null;
    elements: FakeElement[] = [];
    location = { origin };
    defaultView = {
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
      HTMLInputElement: { prototype: FakeElement.prototype },
      HTMLTextAreaElement: { prototype: FakeElement.prototype },
      setTimeout: () => 0,
    };

    querySelectorAll(): FakeElement[] {
      return this.elements;
    }
  }

  const notFound = { found: false };
  const inspect = (doc: FakeDocument) => injectedFillFields(null, doc as unknown as Document)[0] ?? notFound;
  const fill = (doc: FakeDocument, name: string, value: string, expectedOrigin = origin) =>
    injectedFillFields(
      { origin: expectedOrigin, group: false, keys: [{ name, value }] },
      doc as unknown as Document,
    )[0] ?? notFound;
  /** Fill a group where each value is `<name>-value`. Returns the names that found a field. */
  const fillGroup = (doc: FakeDocument, names: string[], expectedOrigin = origin) =>
    injectedFillFields(
      { origin: expectedOrigin, group: true, keys: names.map((name) => ({ name, value: `${name}-value` })) },
      doc as unknown as Document,
    )
      .map((match) => match.keyName)
      .sort();
  const input = (doc: FakeDocument, attrs: Record<string, string>) => new FakeElement(doc, "input", attrs);

  function createLoginForm() {
    const doc = new FakeDocument();
    const email = new FakeElement(doc, "input", { type: "email", name: "email", placeholder: "Email" });
    const password = new FakeElement(doc, "input", { type: "password", name: "password", placeholder: "Password" });
    return { doc, email, password };
  }

  it("fills the visible password field over a focused search box, and dispatches the events forms listen to", () => {
    const doc = new FakeDocument();
    const searchBox = new FakeElement(doc, "input", { type: "text", name: "q", placeholder: "Search" });
    const hiddenToken = new FakeElement(doc, "input", { type: "password", name: "hidden_pass" });
    hiddenToken.hidden = true;
    const tokenInput = new FakeElement(doc, "input", { type: "password", placeholder: "KPI Wall Token" });

    const expected = { found: true, label: "KPI Wall Token", inputType: "password", isFocused: false };
    expect(inspect(doc)).toMatchObject(expected);
    expect(tokenInput.value).toBe("");
    expect(fill(doc, "KPI_WALL_TOKEN", "fake-kpi-secret-999")).toMatchObject(expected);
    expect(tokenInput.value).toBe("fake-kpi-secret-999");
    expect(hiddenToken.value).toBe("");
    expect(tokenInput.events).toEqual(["input", "change", "blur", "focusout"]);

    searchBox.focus();
    expect(inspect(doc)).toMatchObject({ label: "KPI Wall Token", isFocused: false });
    fill(doc, "KPI_WALL_TOKEN", "second-fill");
    expect([searchBox.value, tokenInput.value]).toEqual(["", "second-fill"]);
  });

  it("fills a multi-field login in either order, whatever has focus", () => {
    const { doc, email, password } = createLoginForm();
    email.focus();
    fill(doc, "OWNER_PASSWORD", "fake-pass");
    expect([email.value, password.value]).toEqual(["", "fake-pass"]);

    // The password field has focus now. The email key must still go to the email field.
    fill(doc, "OWNER_EMAIL", "me@example.com");
    expect([email.value, password.value]).toEqual(["me@example.com", "fake-pass"]);
  });

  it("refuses to put a secret into the email step of a multi-step login, or an email into a password box", () => {
    const step1 = new FakeDocument();
    const email = new FakeElement(step1, "input", { type: "text", autocomplete: "username" });
    email.focus();
    expect(fill(step1, "OWNER_PASSWORD", "fake-pass").found).toBe(false);
    expect(email.value).toBe("");
    expect(fill(step1, "OWNER_EMAIL", "me@example.com").found).toBe(true);

    const step2 = new FakeDocument();
    const password = new FakeElement(step2, "input", { type: "password" });
    expect(fill(step2, "OWNER_EMAIL", "me@example.com").found).toBe(false);
    expect(password.value).toBe("");
  });

  it("reaches open shadow roots and same-origin iframes, and skips a cross-origin iframe", () => {
    for (const property of ["shadowRoot", "contentDocument"] as const) {
      const doc = new FakeDocument();
      const inner = new FakeDocument();
      const token = new FakeElement(inner, "input", { type: "password" });
      new FakeElement(doc, "div")[property] = inner;
      expect(fill(doc, "API_KEY", "fake-inner").found).toBe(true);
      expect(token.value).toBe("fake-inner");
    }

    const crossOrigin = new FakeDocument();
    new FakeElement(crossOrigin, "iframe");
    expect(fill(crossOrigin, "API_KEY", "fake-inner").found).toBe(false);
  });

  it("writes nothing when the page moved to another origin after the reveal", () => {
    const { doc, password } = createLoginForm();
    expect(fill(doc, "OWNER_PASSWORD", "fake-pass", "https://github.com").found).toBe(false);
    expect(password.value).toBe("");
  });

  const readableFields: [string, string, Record<string, string>][] = [
    ["auth[username]", "input", { name: "auth[username]" }],
    ["passport_username", "input", { name: "passport_username" }],
    ["passportNumber", "input", { name: "passportNumber" }],
    ["search type", "input", { type: "search", name: "q" }],
    ["search text", "input", { name: "q", placeholder: "Search" }],
    ["unlabelled text", "input", { name: "q" }],
    ["comment", "textarea", { name: "comment", placeholder: "Comment on this login token" }],
    ["Account", "input", { placeholder: "Account" }],
    ["account_login", "input", { name: "account_login" }],
    ["userEmail", "input", { name: "authUserEmail" }],
    ["handle", "input", { name: "auth_handle" }],
    ["one-time code", "input", { name: "otp", autocomplete: "one-time-code" }],
    ["token name", "input", { placeholder: "Token name" }],
  ];

  it.each(readableFields)("never writes a password or token into a focused readable field: %s", (_, tag, attrs) => {
    for (const keyName of [
      "OWNER_PASSWORD",
      "DB_PASSWD",
      "SMTP_PWD",
      "PASSWORD_OLD",
      "adminPassword",
      "API_KEY",
      "GITHUB_PAT",
    ]) {
      const doc = new FakeDocument();
      const readable = new FakeElement(doc, tag, attrs);
      readable.focus();
      expect(fill(doc, keyName, "fake-secret").found).toBe(false);
      expect(fillGroup(doc, [keyName, "OWNER_REGION"])).toEqual([]);

      // With a password box next to it, the value goes there instead.
      const password = input(doc, { type: "password" });
      readable.focus();
      expect(fill(doc, keyName, "fake-secret").found).toBe(true);
      expect([readable.value, password.value]).toEqual(["", "fake-secret"]);
    }
  });

  it("never writes a password into a readable field that asks for a password or a token", () => {
    const doc = new FakeDocument();
    const fields = [input(doc, { name: "password" }), input(doc, { name: "api_token" })];
    for (const field of fields) {
      field.focus();
      expect(fill(doc, "OWNER_PASSWORD", "fake-secret").found).toBe(false);
    }
    expect(fillGroup(doc, ["OWNER_EMAIL", "OWNER_PASSWORD"])).toEqual([]);
    expect(fields.map((el) => el.value)).toEqual(["", ""]);
  });

  it.each([
    ["API_KEY", "input", { placeholder: "API key" }],
    ["GITHUB_TOKEN", "input", { name: "user[auth_token]" }],
    ["OPENROUTER_API_KEY", "input", { name: "accountApiKey" }],
    ["STRIPE_SECRET_KEY", "textarea", { placeholder: "Paste your secret key" }],
    ["SHOP_CODE", "input", { placeholder: "Shop code" }],
  ] as [string, string, Record<string, string>][])(
    "still fills %s into a field that asks for it",
    (keyName, tag, attrs) => {
      const doc = new FakeDocument();
      const search = input(doc, { type: "search" });
      const target = new FakeElement(doc, tag, attrs);
      search.focus();
      expect(fill(doc, keyName, "fake-key").found).toBe(true);
      expect([search.value, target.value]).toEqual(["", "fake-key"]);
    },
  );

  it.each([
    ["TOKEN", "Token name"],
    ["acme:TOKEN", "Token name"],
    ["API_KEY", "API key name"],
    ["API_KEY", "API key label"],
    ["SECRET", "Secret name"],
    ["SECRET", "Secret title"],
    ["TOKEN", "Token identifier"],
    ["ACCESS_KEY", "Access key ID"],
  ])("never writes %s into the readable field %s", (keyName, label) => {
    const doc = new FakeDocument();
    const readable = input(doc, { placeholder: label });
    readable.focus();
    expect(fill(doc, keyName, "fake-secret").found).toBe(false);
    expect(fillGroup(doc, [keyName, "OWNER_REGION"])).toEqual([]);

    const real = input(doc, { name: "api_key" });
    expect(fill(doc, keyName, "fake-secret").found).toBe(true);
    expect([readable.value, real.value]).toEqual(["", "fake-secret"]);
    expect(fillGroup(doc, [keyName, "OWNER_REGION"])).toEqual([keyName]);
    expect([readable.value, real.value]).toEqual(["", `${keyName}-value`]);
  });

  it("fills ACCESS_KEY_ID into its own field, next to the secret key", () => {
    for (const focusFirst of [true, false]) {
      const doc = new FakeDocument();
      const id = input(doc, { placeholder: "Access key ID" });
      const secret = input(doc, { type: "password", placeholder: "Secret access key" });
      if (focusFirst) id.focus();
      fill(doc, "AWS_SECRET_ACCESS_KEY", "fake-secret");
      fill(doc, "ACCESS_KEY_ID", "fake-id");
      expect([id.value, secret.value]).toEqual(["fake-id", "fake-secret"]);
    }
  });

  it("fills a plain `identifier` login step from a group", () => {
    const doc = new FakeDocument();
    const identifier = input(doc, { name: "identifier" });
    expect(fillGroup(doc, ["OWNER_EMAIL", "OWNER_PASSWORD"])).toEqual(["OWNER_EMAIL"]);
    expect(identifier.value).toBe("OWNER_EMAIL-value");
  });

  it("fills every field of a 2-key group at once, whatever has focus", () => {
    const { doc, email, password } = createLoginForm();
    password.focus();
    expect(fillGroup(doc, ["OWNER_EMAIL", "OWNER_PASSWORD"])).toEqual(["OWNER_EMAIL", "OWNER_PASSWORD"]);
    expect([email.value, password.value]).toEqual(["OWNER_EMAIL-value", "OWNER_PASSWORD-value"]);
  });

  it("fills a 4-key group by field meaning and leaves unrelated fields alone", () => {
    const doc = new FakeDocument();
    const search = input(doc, { type: "search", placeholder: "Search users by email" });
    const org = input(doc, { name: "login_org", placeholder: "Organization" });
    const user = input(doc, { name: "login_user" });
    const password = input(doc, { type: "password", name: "password" });
    const apiKey = input(doc, { type: "password", name: "api_key" });
    const promo = input(doc, { name: "promo_code" });
    fillGroup(doc, ["EMAIL", "PASSWORD", "ORG_SLUG", "API_KEY"]);
    expect([org, user, password, apiKey, search, promo].map((el) => el.value)).toEqual([
      "ORG_SLUG-value",
      "EMAIL-value",
      "PASSWORD-value",
      "API_KEY-value",
      "",
      "",
    ]);
  });

  it("fills only the visible step of a multi-step login, then the next one", () => {
    const { doc, email, password } = createLoginForm();
    const names = ["OWNER_EMAIL", "OWNER_PASSWORD"];
    password.hidden = true;
    expect(fillGroup(doc, names)).toEqual(["OWNER_EMAIL"]);
    expect(password.value).toBe("");

    email.hidden = true;
    password.hidden = false;
    expect(fillGroup(doc, names)).toEqual(["OWNER_PASSWORD"]);
    expect([email.value, password.value]).toEqual(["OWNER_EMAIL-value", "OWNER_PASSWORD-value"]);
  });

  it("matches a group without values first, and writes nothing", () => {
    const { doc, email, password } = createLoginForm();
    const keys = [{ name: "OWNER_EMAIL" }, { name: "OWNER_PASSWORD" }];
    expect(injectedFillFields({ origin, group: true, keys }, doc as unknown as Document)).toHaveLength(2);
    expect([email, password].flatMap((el) => [el.value, ...el.events])).toEqual(["", ""]);
  });

  it("puts no group value into a neutral field, a code field, or a page on another origin", () => {
    const doc = new FakeDocument();
    const fields = [input(doc, { name: "q" }), input(doc, { name: "otp", autocomplete: "one-time-code" })];
    fields[0].focus();
    expect(fillGroup(doc, ["OWNER_EMAIL", "OWNER_PASSWORD", "owner:--"])).toEqual([]);

    const login = createLoginForm();
    expect(fillGroup(login.doc, ["OWNER_EMAIL", "OWNER_PASSWORD"], "https://github.com")).toEqual([]);
    expect([...fields, login.email, login.password].map((el) => el.value).join("")).toBe("");
  });

  it("puts an organization key into its own field, never into the password box", () => {
    const { doc, password } = createLoginForm();
    expect(fill(doc, "ORG_SLUG", "acme").found).toBe(false);
    const org = input(doc, { name: "workspace" });
    expect(fill(doc, "ORG_SLUG", "acme").found).toBe(true);
    expect([org.value, password.value]).toEqual(["acme", ""]);
  });
});

describe("credential groups", () => {
  const key = (folder: string, name: string, scope: "personal" | "work" = "work"): VaultKeyMetadata => ({
    folder,
    name,
    scope,
    provider: "cloudflare_vault",
    updated_at: "",
    hint: "••••",
  });
  const summarize = (keys: VaultKeyMetadata[]) =>
    buildCredentialGroups(keys).map((group) => [group.name, group.roles.join(" + ")]);

  it("pairs sibling keys that share a prefix and leaves unrelated keys alone", () => {
    const folder = "apps/crm/prod";
    const names = [
      "POSTGRES_PASSWORD",
      "OWNER_PASSWORD",
      "OWNER_EMAIL",
      "GAMBI_API_KEY",
      "DATABASE_URL",
      "SUPABASE_URL",
    ];
    expect(summarize(names.map((name) => key(folder, name)))).toEqual([["OWNER", "Email + Password"]]);
  });

  it("builds groups of 3 or more, with or without a prefix", () => {
    expect(
      summarize([
        ...["ORG_SLUG", "PASSWORD", "EMAIL", "API_KEY"].map((name) => key("apps/acme", name)),
        ...["DEMO_ACCOUNT_ID", "DEMO_PASSWORD", "DEMO_USERNAME"].map((name) => key("apps/broker", name)),
      ]),
    ).toEqual([
      ["apps/acme", "Email + Password + API key + Org slug"],
      ["DEMO", "Account ID + Username + Password"],
    ]);
  });

  it("groups any names under an explicit `group:` prefix", () => {
    const names = ["owner:SHOP_CODE", "owner:PIN", "other:ONLY_ONE", "OWNER_EMAIL"];
    expect(summarize(names.map((name) => key("apps/shop", name)))).toEqual([["owner", "Pin + Shop code"]]);
  });

  it("never groups across folders or scopes, nor secrets without an identity", () => {
    expect(
      summarize([
        key("apps/a", "OWNER_EMAIL"),
        key("apps/b", "OWNER_PASSWORD"),
        key("apps/a", "OWNER_PASSWORD", "personal"),
        key("apps/c", "ADMIN_PASSWORD"),
        key("apps/c", "ADMIN_TOKEN"),
      ]),
    ).toEqual([]);
  });
});
