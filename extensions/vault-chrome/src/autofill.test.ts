import type { FieldRequest } from "./dom-filler.ts";
import type { BackgroundRequest, ExtensionSettings } from "./types.ts";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startAutofill } from "./autofill.ts";
import { isAutofillUrl } from "./domains.ts";
import { SYNC_SETTINGS_KEY } from "./storage.ts";
import { toVaultKeyId } from "./types.ts";

type Attrs = Record<string, string>;
type Listener = (message: unknown, sender: unknown, respond: (value: unknown) => void) => boolean | void;

/** Stand-in for a DOM input. The e2e script covers real layout, React, shadow DOM and iframes. */
class FakeInput extends EventTarget {
  tagName = "INPUT";
  id = "";
  style = {};
  shadowRoot = null;
  isConnected = true;
  value: string;
  type: string;
  maxLength: number;
  ownerDocument: FakePage;
  attrs: Attrs;
  constructor(page: FakePage, attrs: Attrs) {
    super();
    this.ownerDocument = page;
    this.attrs = attrs;
    this.type = attrs.type ?? "text";
    this.value = attrs.value ?? "";
    this.maxLength = Number(attrs.maxlength ?? -1);
  }
  getAttribute(name: string): string | null {
    return this.attrs[name] ?? null;
  }
  getBoundingClientRect() {
    return { width: 240, height: 36 };
  }
  closest() {
    return null;
  }
  focus() {
    this.ownerDocument.focusCalls += 1;
  }
}

class FakePage extends EventTarget {
  activeElement = null;
  prerendering = false;
  focusCalls = 0;
  inputs: FakeInput[] = [];
  location: { origin: string; pathname: string };
  defaultView = {
    getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
    HTMLInputElement: {
      prototype: Object.defineProperty({}, "value", {
        set(this: FakeInput, next: string) {
          this.value = next;
        },
      }),
    },
    setTimeout: () => 0,
  };
  constructor(url: string) {
    super();
    const { origin, pathname } = new URL(url);
    this.location = { origin, pathname };
  }
  querySelectorAll(): FakeInput[] {
    return this.inputs;
  }
  /** Render one more field and tell the observers, as a single-page app does. */
  mount(attrs: Attrs): FakeInput {
    const input = new FakeInput(this, attrs);
    this.inputs.push(input);
    this.mutate();
    return input;
  }
  mutate(): void {
    observers.forEach((notify) => notify());
  }
}

const vaultOrigin = "https://open-connector.nicholasyan.site";
const accessKey = { type: "password", name: "key", autocomplete: "current-password" };
const base = { scope: "personal", provider: "cloudflare_vault", updated_at: "", hint: "••••" } as const;
const ownerKey = { ...base, folder: "artifacts/open-artifacts", name: "OWNER_KEY" };
const boardKey = { ...base, folder: "board/hosts/mba-ny", name: "BOARD_OWNER_KEY" };

const observers = new Set<() => void>();
let navigation: EventTarget;
let settings: Partial<ExtensionSettings> = {};
let vaultKeys: (typeof base & { folder: string; name: string })[] = [];
let vaultStatus = { list: 200, reveal: 200 };
let revealed: string[] = [];
let requests = 0;
let scriptTargets: unknown[] = [];
let listener: Listener;

vi.stubGlobal("chrome", {
  runtime: {
    id: "ext",
    getURL: (path: string) => `chrome-extension://ext/${path}`,
    onMessage: { addListener: (added: Listener) => (listener = added) },
  },
});
await import("./background.ts");

const settle = (ms = 0) => vi.advanceTimersByTimeAsync(ms);

/** Send a message as the browser would, with a sender the page cannot forge. */
function send(message: unknown, sender: Record<string, unknown>): Promise<unknown> {
  return new Promise((resolve) => listener(message, { id: "ext", ...sender }, resolve));
}

interface OpenOptions {
  fields?: Attrs[];
  sender?: Record<string, unknown>;
  tabUrl?: string;
  prerendering?: boolean;
}

/** Load a page, wire the content script to the real service worker listener, and run it. */
async function open(url: string, { fields = [accessKey], sender, tabUrl = url, prerendering }: OpenOptions = {}) {
  const page = new FakePage(url);
  page.prerendering = prerendering ?? false;
  page.inputs = fields.map((attrs) => new FakeInput(page, attrs));
  vi.stubGlobal("document", page);
  vi.stubGlobal("location", page.location);
  navigation = new EventTarget();
  vi.stubGlobal("window", { navigation });
  Object.assign(chrome, {
    storage: {
      sync: { get: async () => ({ [SYNC_SETTINGS_KEY]: { vaultOrigin, knownDomainsSeeded: true, ...settings } }) },
      session: { get: async () => ({}) },
    },
    tabs: { get: async () => ({ id: 7, url: tabUrl }) },
    scripting: {
      executeScript: async (script: { target: unknown; func: (r: FieldRequest) => unknown; args: [FieldRequest] }) => {
        scriptTargets.push(script.target);
        return [{ frameId: 0, result: script.func(...script.args) }];
      },
    },
  });
  chrome.runtime.sendMessage = ((message: BackgroundRequest) =>
    send(message, {
      frameId: 0,
      documentId: "doc-1",
      documentLifecycle: "active",
      url,
      origin: new URL(url).origin,
      tab: { id: 7 },
      ...sender,
    })) as typeof chrome.runtime.sendMessage;
  startAutofill();
  await settle();
  return page;
}

const values = (page: FakePage) => page.inputs.map((input) => input.value);

beforeEach(() => {
  vi.useFakeTimers();
  observers.clear();
  settings = {};
  vaultKeys = [ownerKey, boardKey, { ...base, folder: "apps/toonflow", name: "BASIC_AUTH_PASSWORD" }];
  vaultStatus = { list: 200, reveal: 200 };
  revealed = [];
  requests = 0;
  scriptTargets = [];
  vi.stubGlobal(
    "MutationObserver",
    class {
      notify: () => void;
      constructor(notify: () => void) {
        this.notify = notify;
      }
      observe() {
        observers.add(this.notify);
      }
      disconnect() {
        observers.delete(this.notify);
      }
    },
  );
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    requests += 1;
    if (url.endsWith("/reveal")) {
      if (vaultStatus.reveal !== 200) return Response.json({}, { status: vaultStatus.reveal });
      const { name } = JSON.parse(String(init.body)) as { name: string };
      revealed.push(name);
      return Response.json({ item: { name, value: `${name}-value` } });
    }
    return Response.json({ items: vaultKeys }, { status: vaultStatus.list });
  });
});

afterEach(() => {
  vi.useRealTimers();
});

describe("page-load autofill", () => {
  it.each([
    ["alpha", "OWNER_KEY"],
    ["toon", "OWNER_KEY"],
    ["artifacts", "OWNER_KEY"],
    ["board", "BOARD_OWNER_KEY"],
  ])("fills %s.nicholasyan.site with %s on load, in the asking document only", async (sub, name) => {
    const page = await open(`https://${sub}.nicholasyan.site/`);
    expect(values(page)).toEqual([`${name}-value`]);
    expect(revealed).toEqual([name]);
    expect(scriptTargets).toEqual(Array(2).fill({ tabId: 7, documentIds: ["doc-1"] }));
    expect(page.focusCalls).toBe(0);
    expect(observers.size).toBe(0);
  });

  it.each(["alpha", "toon"])("fills a sign-in field that %s mounts late, and gives up after 5 seconds", async (sub) => {
    const page = await open(`https://${sub}.nicholasyan.site/`, { fields: [] });
    expect(requests).toBe(0);
    await settle(3_000);
    const field = page.mount(accessKey);
    await settle(50);
    expect(field.value).toBe("OWNER_KEY-value");

    const idle = await open(`https://${sub}.nicholasyan.site/`, { fields: [] });
    await settle(5_000);
    expect(observers.size).toBe(0);
    const late = idle.mount(accessKey);
    await settle(1_000);
    expect(late.value).toBe("");
  });

  it.each([
    "https://evil.com/",
    "https://nicholasyan.site.evil.com/",
    "https://evilnicholasyan.site/",
    "https://github.com/login",
    "http://alpha.nicholasyan.site/",
    "http://localhost/",
  ])("contacts nothing for %s, even when it is allowlisted", async (url) => {
    settings = { allowedDomains: ["*.nicholasyan.site", "*.github.com", new URL(url).hostname] };
    expect(isAutofillUrl(url)).toBe(false);
    expect(values(await open(url))).toEqual([""]);
    // The page is trusted no more when only the tab, or only the sender, looks right.
    expect(
      values(
        await open(url, {
          sender: { url: "https://alpha.nicholasyan.site/", origin: "https://alpha.nicholasyan.site" },
        }),
      ),
    ).toEqual([""]);
    expect(values(await open(url, { tabUrl: "https://alpha.nicholasyan.site/" }))).toEqual([""]);
    expect(requests).toBe(0);
  });

  it.each([
    ["an iframe", { frameId: 3 }],
    ["an unknown frame", { frameId: undefined }],
    ["a sandboxed document with user content", { origin: "null" }],
    ["an unknown origin", { origin: undefined }],
    ["an unknown document", { documentId: undefined }],
    ["a prerendered document", { documentLifecycle: "prerender" }],
    ["no tab", { tab: undefined }],
  ])("contacts nothing for %s", async (_label, sender) => {
    expect(values(await open("https://alpha.nicholasyan.site/", { sender }))).toEqual([""]);
    expect(requests).toBe(0);
  });

  it.each([
    "data:text/html,<input type=password>",
    "data://alpha.nicholasyan.site/",
    "blob:https://alpha.nicholasyan.site/0b1c",
    "about:blank",
    "",
  ])("does not accept %s as an autofill URL", (url) => {
    expect(isAutofillUrl(url)).toBe(false);
  });

  it.each([
    ["www", ["apps/nicholasyan-site/local/DATABASE_URL"]],
    ["brand-new-app", ["apps/nicholasyan-site/local/DATABASE_URL"]],
    ["", ["apps/nicholasyan-site/local/DATABASE_URL"]],
    ["eatwhat", ["apps/eatwhat/LINEAR_API_KEY", "apps/eatwhat/GEMINI_API_KEY", "apps/eatwhat/MAPS_API_KEY"]],
    ["forex", ["apps/forex-leverager/AI_GATEWAY_API_KEY"]],
    ["wkll", ["apps/wkll/NEON_API_KEY"]],
    ["immich", ["apps/immich/IMMICH_API_KEY"]],
  ])("reveals and writes nothing on '%s' when the app has no sign-in key", async (sub, paths) => {
    vaultKeys = paths.map((path) => {
      const cut = path.lastIndexOf("/");
      return { ...base, folder: path.slice(0, cut), name: path.slice(cut + 1) };
    });
    const page = await open(`https://${sub ? `${sub}.` : ""}nicholasyan.site/`);
    expect(values(page)).toEqual([""]);
    expect(revealed).toEqual([]);
    expect(scriptTargets).toEqual([]);
  });

  it("contacts nothing on the Vault's own origin, a removed domain, or a tab that moved on", async () => {
    await open(`${vaultOrigin}/`);
    await open("https://alpha.nicholasyan.site/", { tabUrl: "https://toon.nicholasyan.site/" });
    settings = { allowedDomains: ["github.com"] };
    await open("https://alpha.nicholasyan.site/");
    expect(requests).toBe(0);
  });

  it("contacts nothing when the setting is off", async () => {
    settings = { autofillOnLoad: false };
    expect(values(await open("https://alpha.nicholasyan.site/"))).toEqual([""]);
    expect(requests).toBe(0);
  });

  it.each([
    ["signed out", { list: 401, reveal: 200 }],
    ["locked list", { list: 428, reveal: 428 }],
    ["locked reveal", { list: 200, reveal: 428 }],
  ])("stays silent when the Vault is %s, and does not ask again", async (_label, status) => {
    vaultStatus = status;
    const page = await open("https://alpha.nicholasyan.site/");
    const before = requests;
    page.mutate();
    await settle(5_000);
    expect(values(page)).toEqual([""]);
    expect(revealed).toEqual([]);
    expect(requests).toBe(before);
  });

  it("never falls back to an unmatched key, but honours a pinned one", async () => {
    vaultKeys = [boardKey];
    expect(values(await open("https://alpha.nicholasyan.site/"))).toEqual([""]);
    expect(revealed).toEqual([]);

    settings = { pinnedByHost: { "alpha.nicholasyan.site": toVaultKeyId(boardKey) } };
    expect(values(await open("https://alpha.nicholasyan.site/"))).toEqual(["BOARD_OWNER_KEY-value"]);
  });

  it.each<[string, Attrs]>([
    ["a pre-filled field", { ...accessKey, value: "mine" }],
    ["a search box", { type: "search", name: "token" }],
    ["a one-time code", { type: "password", autocomplete: "one-time-code" }],
    ["a labelled 2FA token", { name: "token", placeholder: "2FA token" }],
    ["a short code box", { type: "password", name: "key", maxlength: "6" }],
    ["a numeric code box", { name: "token", inputmode: "numeric" }],
    ["a new password", { type: "password", autocomplete: "new-password" }],
    ["a password confirmation", { type: "password", placeholder: "Confirm password" }],
    [
      "an optional token in a settings form",
      { "type": "password", "id": "lv-tok-in", "aria-label": "Gateway token (optional)" },
    ],
    ["a neutral field", { name: "owner_key_note" }],
    ["a lone email box", { type: "email", name: "email" }],
  ])("leaves %s alone and asks the Vault for nothing", async (_label, field) => {
    const page = await open("https://alpha.nicholasyan.site/", { fields: [field] });
    await settle(5_000);
    expect(values(page)).toEqual([field.value ?? ""]);
    expect(requests).toBe(0);
  });

  it("fills once: clearing the field does not bring the value back, on this route or the next", async () => {
    const page = await open("https://alpha.nicholasyan.site/");
    const [field] = page.inputs;
    field.value = "";
    const clear = Object.defineProperties(new Event("input"), {
      isTrusted: { value: true },
      composedPath: { value: () => [field] },
    });
    page.dispatchEvent(clear);
    page.mutate();
    await settle(5_000);
    expect(field.value).toBe("");

    page.location.pathname = "/other";
    navigation.dispatchEvent(new Event("currententrychange"));
    await settle(5_000);
    expect(field.value).toBe("");
    expect(revealed).toHaveLength(1);
  });

  it("looks again on a new route with a new field, not on a query change", async () => {
    const page = await open("https://alpha.nicholasyan.site/");
    page.inputs = [];
    navigation.dispatchEvent(new Event("currententrychange"));
    const ignored = page.mount(accessKey);
    await settle(1_000);
    expect(ignored.value).toBe("");

    page.inputs = [];
    page.location.pathname = "/sign-in";
    navigation.dispatchEvent(new Event("currententrychange"));
    const field = page.mount(accessKey);
    await settle(1_000);
    expect(field.value).toBe("OWNER_KEY-value");
  });

  it("waits for a prerendered page to be shown", async () => {
    const page = await open("https://alpha.nicholasyan.site/", { prerendering: true });
    expect(requests).toBe(0);
    page.prerendering = false;
    page.dispatchEvent(new Event("prerenderingchange"));
    await settle();
    expect(values(page)).toEqual(["OWNER_KEY-value"]);
  });

  it("fills a matched credential group, keeping what is already typed", async () => {
    vaultKeys = ["ADMIN_EMAIL", "ADMIN_PASSWORD"].map((name) => ({ ...base, folder: "apps/crm", name }));
    const email = { type: "email", name: "email" };
    const password = { type: "password", name: "password" };
    const url = "https://crm.nicholasyan.site/";
    expect(values(await open(url, { fields: [email, password] }))).toEqual([
      "ADMIN_EMAIL-value",
      "ADMIN_PASSWORD-value",
    ]);
    expect(values(await open(url, { fields: [{ ...email, value: "me@x.io" }, password] }))).toEqual([
      "me@x.io",
      "ADMIN_PASSWORD-value",
    ]);
  });
});

describe("message boundary", () => {
  it("refuses every other request from a content script, and from other extensions", async () => {
    await open("https://alpha.nicholasyan.site/", { fields: [] });
    const page = { url: "https://alpha.nicholasyan.site/", frameId: 0, documentId: "doc-1", tab: { id: 7 } };
    const { scope, folder, name } = ownerKey;
    const key = { scope, folder, name };
    for (const message of [
      { type: "COPY_KEY", key },
      { type: "FILL_KEYS", tabId: 7, hostname: "alpha.nicholasyan.site", keys: [key] },
      { type: "GET_POPUP_STATE", tabId: 7 },
      { type: "SAVE_SETTINGS", settings: { vaultOrigin: "https://evil.com" } },
    ]) {
      expect(await send(message, page)).toMatchObject({ ok: false, message: "Untrusted message sender." });
    }
    expect(await send({ type: "AUTOFILL_PAGE" }, { ...page, id: "other" })).toMatchObject({ ok: false });
    expect(requests).toBe(0);

    const popup = { url: "chrome-extension://ext/popup.html" };
    expect(await send({ type: "COPY_KEY", key }, popup)).toMatchObject({ ok: true, value: "OWNER_KEY-value" });
  });
});
