import type { ChromeStorageArea } from "./chrome-types.ts";
import type { VaultKeyMetadata } from "./types.ts";

import { describe, expect, it, vi } from "vitest";
import { injectedFillTargetField, injectedInspectTargetField } from "./dom-filler.ts";
import {
  DEFAULT_ALLOWED_DOMAINS,
  matchAllowedDomain,
  normalizeDomainPattern,
  normalizeVaultOrigin,
  parseTabLocation,
  sanitizeAllowedDomains,
} from "./domains.ts";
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

  it("extracts primary subdomain tokens with alias expansion", () => {
    const tokens = extractHostTokens("finance.nicholasyan.site");
    expect(tokens.primaryTokens).toContain("finance");
    expect(tokens.primaryTokens).toContain("pft");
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
      "clipboardClearSeconds",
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
        data: {
          output: {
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
          output: {
            name: "OWNER_KEY",
            scope: "personal",
            folder: "finance/pft",
            value: "test-secret-value-123",
            provider: "cloudflare_vault",
            updated_at: "2026-12-18T00:00:00Z",
            hint: "••••_123",
          },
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

describe("DOM input detection and React-compatible filling", () => {
  class FakeElement {
    tagName: string;
    type: string;
    disabled = false;
    readOnly = false;
    hidden = false;
    id = "";
    style: Record<string, string> = {};
    attrs: Record<string, string> = {};
    events: Event[] = [];
    focused = false;
    private _value = "";
    _valueTracker = {
      lastValue: "",
      setValue(v: string) {
        this.lastValue = v;
      },
    };
    ownerDocument: FakeDocument;

    constructor(doc: FakeDocument, tagName: string, attrs: Record<string, string> = {}) {
      this.ownerDocument = doc;
      this.tagName = tagName.toUpperCase();
      this.type = attrs.type ?? "text";
      this.id = attrs.id ?? "";
      this.attrs = attrs;
    }

    get value(): string {
      return this._value;
    }

    set value(next: string) {
      this._value = next;
    }

    getAttribute(name: string): string | null {
      return this.attrs[name] ?? null;
    }

    getBoundingClientRect() {
      return this.hidden ? { width: 0, height: 0 } : { width: 240, height: 36 };
    }

    focus() {
      this.focused = true;
      this.ownerDocument.activeElement = this;
    }

    dispatchEvent(event: Event): boolean {
      this.events.push(event);
      return true;
    }

    closest() {
      return null;
    }
  }

  class FakeDocument {
    activeElement: FakeElement | null = null;
    elements: FakeElement[] = [];
    defaultView = {
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
      HTMLInputElement: { prototype: FakeElement.prototype },
      HTMLTextAreaElement: { prototype: FakeElement.prototype },
      InputEvent: undefined,
      setTimeout: () => 0,
    };

    querySelectorAll(): FakeElement[] {
      return this.elements;
    }

    querySelector(): null {
      return null;
    }
  }

  it("prefers focused input, falls back to password or token field, and dispatches input + change", () => {
    const doc = new FakeDocument();
    const searchBox = new FakeElement(doc, "input", { type: "text", name: "q", placeholder: "Search" });
    const hiddenToken = new FakeElement(doc, "input", { type: "password", name: "hidden_pass" });
    hiddenToken.hidden = true;
    const tokenInput = new FakeElement(doc, "input", {
      type: "password",
      name: "kpi_token",
      placeholder: "KPI Wall Token",
    });
    doc.elements = [searchBox, hiddenToken, tokenInput];

    const inspected = injectedInspectTargetField(doc as unknown as Document);
    expect(inspected).toEqual({
      found: true,
      label: "KPI Wall Token",
      inputType: "password",
      isFocused: false,
    });

    const filled = injectedFillTargetField("fake-kpi-secret-999", doc as unknown as Document);
    expect(filled).toEqual({
      ok: true,
      fieldLabel: "KPI Wall Token",
      inputType: "password",
    });
    expect(tokenInput.value).toBe("fake-kpi-secret-999");
    expect(tokenInput.focused).toBe(true);
    expect(tokenInput.events.map((e) => e.type)).toEqual(["input", "change"]);

    // When another input is explicitly focused, fill respects the focused field.
    searchBox.focus();
    const inspectedFocused = injectedInspectTargetField(doc as unknown as Document);
    expect(inspectedFocused.isFocused).toBe(true);
    expect(inspectedFocused.label).toBe("Search");
    const filledFocused = injectedFillTargetField("focused-val-123", doc as unknown as Document);
    expect(filledFocused.ok).toBe(true);
    expect(searchBox.value).toBe("focused-val-123");
  });
});
