import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer as createHttpsServer } from "node:https";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

interface PlaywrightModule {
  chromium: {
    launchPersistentContext(userDataDir: string, options: Record<string, unknown>): Promise<PlaywrightContext>;
  };
}

interface PlaywrightContext {
  serviceWorkers(): PlaywrightWorker[];
  waitForEvent(event: "serviceworker", options?: { timeout?: number }): Promise<PlaywrightWorker>;
  newPage(): Promise<PlaywrightPage>;
  close(): Promise<void>;
}

interface PlaywrightWorker {
  url(): string;
  evaluate<T>(fn: () => T | Promise<T>): Promise<T>;
  evaluate<T, Arg>(fn: (arg: Arg) => T | Promise<T>, arg: Arg): Promise<T>;
}

interface PlaywrightPage {
  goto(url: string, options?: Record<string, unknown>): Promise<unknown>;
  waitForSelector(selector: string, options?: Record<string, unknown>): Promise<unknown>;
  locator(selector: string): PlaywrightLocator;
  setViewportSize(size: { width: number; height: number }): Promise<void>;
  evaluate<T>(fn: () => T | Promise<T>): Promise<T>;
  evaluate<T, Arg>(fn: (arg: Arg) => T | Promise<T>, arg: Arg): Promise<T>;
  screenshot(options: {
    path: string;
    clip?: { x: number; y: number; width: number; height: number };
  }): Promise<Buffer>;
  on(event: "pageerror" | "console", handler: (arg: unknown) => void): void;
  close(): Promise<void>;
}

interface PlaywrightLocator {
  textContent(): Promise<string | null>;
  click(): Promise<void>;
  count(): Promise<number>;
  first(): PlaywrightLocator;
  nth(index: number): PlaywrightLocator;
  boundingBox(): Promise<{ x: number; y: number; width: number; height: number } | null>;
}

const TEST_SECRET_VALUE = "ocv_e2e_synthetic_kpi_token_9f4b2c8e";
const SESSION_COOKIE_NAME = "oomol_connect_admin_session";
const SESSION_COOKIE_VALUE = "v1.e2e.mock.session.cookie";

const args = process.argv.slice(2);
const extensionDir = resolve(readArg(args, "--extension") ?? join(process.cwd(), "extensions/vault-chrome/dist"));
const shotsDir = readArg(args, "--shots") ? resolve(readArg(args, "--shots")!) : null;

if (!existsSync(join(extensionDir, "manifest.json"))) {
  throw new Error(`Built extension not found at ${extensionDir}. Run npm run build:vault-extension first.`);
}

const playwright = await loadPlaywright();
const tempRoot = await mkdtemp(join(tmpdir(), "oc-vault-ext-e2e-"));
const userDataDir = join(tempRoot, "chrome-profile");
const cert = await createSelfSignedCert(tempRoot);

const counters = {
  revealCalls: 0,
  listCalls: 0,
};
let requireBiometric = false;
let lastCookieHeaderOnList = "";
let lastCookieHeaderOnReveal = "";

const mockKeys = [
  {
    name: "KPI_WALL_TOKEN",
    scope: "personal",
    folder: "apps/kpi-wall",
    provider: "cloudflare_vault",
    updated_at: "2026-12-18T12:38:38Z",
    hint: "••••2c8e",
    description: "KPI dashboard owner token",
  },
  {
    name: "BOARD_OWNER_KEY",
    scope: "personal",
    folder: "board/hosts/mba-ny",
    provider: "cloudflare_vault",
    updated_at: "2026-12-17T06:22:58Z",
    hint: "••••0cmQ",
  },
  {
    name: "OWNER_KEY",
    scope: "personal",
    folder: "finance/pft",
    provider: "cloudflare_vault",
    updated_at: "2026-12-17T06:22:47Z",
    hint: "••••wzxw",
  },
  {
    name: "OWNER_KEY",
    scope: "personal",
    folder: "artifacts/open-artifacts",
    provider: "cloudflare_vault",
    updated_at: "2026-12-17T06:23:09Z",
    hint: "••••ZhGQ",
  },
  {
    name: "LLAMA_API_KEY",
    scope: "personal",
    folder: "apps/llm-nypc/prod",
    provider: "cloudflare_vault",
    updated_at: "2026-12-17T06:49:46Z",
    hint: "••••o_8Y",
  },
];

const server = createHttpsServer({ key: cert.key, cert: cert.cert }, (req, res) => {
  const host = (req.headers.host ?? "").split(":")[0]?.toLowerCase() ?? "";
  const url = new URL(req.url ?? "/", `https://${host || "localhost"}`);

  if (host === "open-connector.nicholasyan.site") {
    if (url.pathname === "/test-login") {
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "set-cookie": `${SESSION_COOKIE_NAME}=${SESSION_COOKIE_VALUE}; HttpOnly; SameSite=Strict; Secure; Path=/`,
      });
      res.end("<!doctype html><html><body><h1>Signed in</h1></body></html>");
      return;
    }

    const cookieHeader = req.headers.cookie ?? "";
    const hasValidCookie = cookieHeader.includes(`${SESSION_COOKIE_NAME}=${SESSION_COOKIE_VALUE}`);

    if (url.pathname === "/api/vault/keys" && req.method === "GET") {
      counters.listCalls += 1;
      lastCookieHeaderOnList = cookieHeader;
      if (!hasValidCookie) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: { code: "unauthorized", message: "Sign in required." } }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify({ items: mockKeys }));
      return;
    }

    if (url.pathname === "/api/vault/keys/reveal" && req.method === "POST") {
      counters.revealCalls += 1;
      lastCookieHeaderOnReveal = cookieHeader;
      if (!hasValidCookie) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: { code: "unauthorized", message: "Sign in required." } }));
        return;
      }
      if (requireBiometric) {
        res.writeHead(428, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            error: {
              code: "vault_biometric_required",
              message: "Verify with Touch ID / Face ID to copy or reveal vault keys.",
            },
          }),
        );
        return;
      }
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
          scope?: string;
          folder?: string;
          name?: string;
        };
        res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(
          JSON.stringify({
            item: {
              name: body.name ?? "KPI_WALL_TOKEN",
              scope: body.scope ?? "personal",
              folder: body.folder ?? "apps/kpi-wall",
              value: TEST_SECRET_VALUE,
              provider: "cloudflare_vault",
              updated_at: "2026-12-18T12:38:38Z",
              hint: "••••2c8e",
            },
          }),
        );
      });
      return;
    }
  }

  if (host === "kpi.nicholasyan.site") {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(renderMockKpiPage());
    return;
  }

  if (host === "example.com") {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(renderMockBlockedPage());
    return;
  }

  res.writeHead(404, { "content-type": "text/plain" });
  res.end("Not found");
});

await new Promise<void>((resolveListen) => server.listen(0, "127.0.0.1", () => resolveListen()));
const address = server.address();
if (!address || typeof address === "string") {
  throw new Error("Failed to bind mock HTTPS server");
}
const port = address.port;
const vaultOrigin = `https://open-connector.nicholasyan.site:${port}`;

if (shotsDir) {
  await mkdir(shotsDir, { recursive: true });
}

const pageErrors: string[] = [];
let context: PlaywrightContext | null = null;

try {
  context = await playwright.chromium.launchPersistentContext(userDataDir, {
    headless: false,
    args: [
      `--disable-extensions-except=${extensionDir}`,
      `--load-extension=${extensionDir}`,
      "--ignore-certificate-errors",
      "--no-proxy-server",
      "--host-resolver-rules=MAP *.nicholasyan.site 127.0.0.1, MAP nicholasyan.site 127.0.0.1, MAP example.com 127.0.0.1",
      "--no-first-run",
      "--no-default-browser-check",
      "--window-position=-2400,-2400",
    ],
    colorScheme: "dark",
  });

  let worker = context.serviceWorkers()[0];
  if (!worker) {
    worker = await context.waitForEvent("serviceworker", { timeout: 15_000 });
  }
  const extensionId = new URL(worker.url()).host;
  assert(extensionId.length > 0, "Extension ID should be non-empty");
  console.log(`[e2e] Loaded MV3 extension ${extensionId}`);

  // Point the extension to our local HTTPS mock Vault origin (`https://open-connector.nicholasyan.site:<port>`).
  await worker.evaluate(async (origin: string) => {
    const g = globalThis as unknown as {
      chrome: {
        storage: {
          sync: { set(items: Record<string, unknown>): Promise<void> };
        };
      };
    };
    await g.chrome.storage.sync.set({
      vault_extension_settings_v1: {
        vaultOrigin: origin,
        allowedDomains: ["*.nicholasyan.site"],
        clipboardClearSeconds: 30,
        pinnedByHost: {},
      },
    });
  }, vaultOrigin);

  // 1. Sign in on `https://open-connector.nicholasyan.site:<port>/test-login` to receive a real SameSite=Strict HttpOnly cookie.
  const loginPage = await context.newPage();
  loginPage.on("pageerror", (err) => pageErrors.push(`login: ${String(err)}`));
  await loginPage.goto(`${vaultOrigin}/test-login`, { waitUntil: "domcontentloaded" });
  await loginPage.close();

  // 2. Non-allowlisted domain test (`https://example.com:<port>/`).
  const blockedPage = await context.newPage();
  blockedPage.on("pageerror", (err) => pageErrors.push(`blocked: ${String(err)}`));
  await blockedPage.goto(`https://example.com:${port}/`, { waitUntil: "domcontentloaded" });
  const blockedTabId = await findTabIdByHost(worker, "example.com");

  const blockedPopup = await context.newPage();
  blockedPopup.on("pageerror", (err) => pageErrors.push(`blockedPopup: ${String(err)}`));
  await blockedPopup.setViewportSize({ width: 384, height: 220 });
  await blockedPopup.goto(`chrome-extension://${extensionId}/popup.html?tabId=${blockedTabId}`, {
    waitUntil: "domcontentloaded",
  });
  await blockedPopup.waitForSelector(".state-title", { timeout: 10_000 });
  const blockedTitle = (await blockedPopup.locator(".state-title").textContent())?.trim();
  assert(blockedTitle === "Domain not allowed", `Expected 'Domain not allowed', got '${blockedTitle}'`);
  assert((await blockedPopup.locator(".key-row").count()) === 0, "Blocked domain must render 0 keys");
  assertEqual(counters.revealCalls, 0, "Blocked domain must never trigger reveal");
  if (shotsDir) {
    await capturePopupShot(blockedPopup, join(shotsDir, "popup-blocked-domain.png"));
  }
  console.log("[e2e] PASS: non-allowlisted domain blocked cleanly");

  // 3. Allowlisted domain (`https://kpi.nicholasyan.site:<port>/`) + SameSite=Strict cookie + ranking + on-demand fill.
  const kpiPage = await context.newPage();
  await blockedPopup.close();
  await blockedPage.close();
  kpiPage.on("pageerror", (err) => pageErrors.push(`kpi: ${String(err)}`));
  await kpiPage.setViewportSize({ width: 520, height: 420 });
  await kpiPage.goto(`https://kpi.nicholasyan.site:${port}/`, { waitUntil: "domcontentloaded" });
  const kpiTabId = await findTabIdByHost(worker, "kpi.nicholasyan.site");

  const matchedPopup = await context.newPage();
  matchedPopup.on("pageerror", (err) => pageErrors.push(`matchedPopup: ${String(err)}`));
  await matchedPopup.setViewportSize({ width: 384, height: 440 });
  await matchedPopup.goto(`chrome-extension://${extensionId}/popup.html?tabId=${kpiTabId}`, {
    waitUntil: "domcontentloaded",
  });
  await matchedPopup.waitForSelector(".key-row", { timeout: 10_000 });

  assert(
    lastCookieHeaderOnList.includes(`${SESSION_COOKIE_NAME}=${SESSION_COOKIE_VALUE}`),
    `Expected SameSite=Strict admin session cookie on /api/vault/keys, got '${lastCookieHeaderOnList}'`,
  );
  assertEqual(counters.revealCalls, 0, "Opening popup must NOT reveal any secret before Fill is clicked");

  const firstKeyName = (await matchedPopup.locator(".key-row .key-name").first().textContent())?.trim();
  assert(firstKeyName === "KPI_WALL_TOKEN", `Expected KPI_WALL_TOKEN ranked #1, got '${firstKeyName}'`);
  const fieldChip = (await matchedPopup.locator(".field-chip").textContent())?.trim();
  assert(fieldChip?.includes("KPI Wall Token"), `Expected target field chip 'KPI Wall Token', got '${fieldChip}'`);

  if (shotsDir) {
    await capturePopupShot(matchedPopup, join(shotsDir, "popup-matched-domain.png"));
  }

  // Click Fill on KPI_WALL_TOKEN -> triggers on-demand reveal + React-compatible input fill.
  await matchedPopup.locator(".key-row .btn-fill").first().click();
  await matchedPopup.waitForSelector(".status-toast.ok", { timeout: 10_000 });
  const toastText = (await matchedPopup.locator(".status-toast.ok").textContent())?.trim();
  assert(toastText?.includes("Filled KPI_WALL_TOKEN"), `Unexpected fill toast: '${toastText}'`);
  assertEqual(counters.revealCalls, 1, `Expected exactly 1 reveal call, got ${counters.revealCalls}`);
  assert(
    lastCookieHeaderOnReveal.includes(`${SESSION_COOKIE_NAME}=${SESSION_COOKIE_VALUE}`),
    `Expected SameSite=Strict admin session cookie on /api/vault/keys/reveal`,
  );

  const pageFillState = await kpiPage.evaluate(() => {
    const input = document.getElementById("kpi-token") as HTMLInputElement;
    const w = window as unknown as {
      __reactState: string;
      __events: string[];
    };
    return {
      inputValue: input.value,
      reactState: w.__reactState,
      events: w.__events,
    };
  });
  assert(pageFillState.inputValue === TEST_SECRET_VALUE, "Input value must match revealed secret");
  assert(pageFillState.reactState === TEST_SECRET_VALUE, "React controlled state must update on Fill");
  assert(
    pageFillState.events.includes("input") && pageFillState.events.includes("change"),
    `Expected input and change events, got ${JSON.stringify(pageFillState.events)}`,
  );

  if (shotsDir) {
    await kpiPage.screenshot({ path: join(shotsDir, "popup-filled-form.png") });
  }
  console.log("[e2e] PASS: SameSite=Strict cookie + subdomain ranking + on-demand React-compatible Fill");

  // 4. Verify ZERO secret plaintext values exist in any Chrome storage area (sync, local, session).
  const storageDump = await worker.evaluate(async () => {
    const g = globalThis as unknown as {
      chrome: {
        storage: {
          sync: { get(k: null): Promise<Record<string, unknown>> };
          local: { get(k: null): Promise<Record<string, unknown>> };
          session?: { get(k: null): Promise<Record<string, unknown>> };
        };
      };
    };
    const [sync, local, session] = await Promise.all([
      g.chrome.storage.sync.get(null),
      g.chrome.storage.local.get(null),
      g.chrome.storage.session ? g.chrome.storage.session.get(null) : Promise.resolve({}),
    ]);
    return JSON.stringify({ sync, local, session });
  });
  assert(!storageDump.includes(TEST_SECRET_VALUE), "Secret value must NEVER be persisted in chrome.storage");
  console.log("[e2e] PASS: zero secret plaintext in chrome.storage (sync/local/session)");

  // 5. Verify HTTP 428 biometric lock state renders cleanly.
  requireBiometric = true;
  await matchedPopup.locator(".key-row .btn-fill").first().click();
  await matchedPopup.waitForSelector(".state-title", { timeout: 10_000 });
  const bioTitle = (await matchedPopup.locator(".state-title").textContent())?.trim();
  assert(bioTitle === "Touch ID unlock required", `Expected Touch ID prompt, got '${bioTitle}'`);
  console.log("[e2e] PASS: HTTP 428 Touch ID unlock state handled cleanly");

  await matchedPopup.close();
  await kpiPage.close();

  assert(pageErrors.length === 0, `Unexpected page/extension errors: ${pageErrors.join("; ")}`);
  console.log(
    `[e2e] ALL CHECKS PASSED (listCalls=${counters.listCalls}, revealCalls=${counters.revealCalls}, errors=0${shotsDir ? `, shots=${shotsDir}` : ""})`,
  );
} finally {
  if (context) {
    await context.close();
  }
  server.close();
  await rm(tempRoot, { recursive: true, force: true });
}

async function capturePopupShot(page: PlaywrightPage, outPath: string): Promise<void> {
  const box = await page.locator(".popup-shell").boundingBox();
  if (box && box.width > 0 && box.height > 0) {
    await page.screenshot({
      path: outPath,
      clip: {
        x: Math.max(0, Math.floor(box.x)),
        y: Math.max(0, Math.floor(box.y)),
        width: Math.ceil(box.width),
        height: Math.ceil(box.height),
      },
    });
    return;
  }
  await page.screenshot({ path: outPath });
}

async function findTabIdByHost(worker: PlaywrightWorker, expectedHost: string): Promise<number> {
  const tabId = await worker.evaluate(async (host: string) => {
    const g = globalThis as unknown as {
      chrome: { tabs: { query(q: Record<string, unknown>): Promise<Array<{ id?: number; url?: string }>> } };
    };
    const tabs = await g.chrome.tabs.query({});
    for (const tab of tabs) {
      if (tab.url && typeof tab.id === "number") {
        try {
          if (new URL(tab.url).hostname === host) {
            return tab.id;
          }
        } catch {
          // ignore
        }
      }
    }
    return -1;
  }, expectedHost);
  assert(tabId > 0, `Could not find Chromium tab for ${expectedHost}`);
  return tabId;
}

async function createSelfSignedCert(dir: string): Promise<{ key: string; cert: string }> {
  const keyPath = join(dir, "key.pem");
  const certPath = join(dir, "cert.pem");
  const confPath = join(dir, "openssl.cnf");
  const conf = [
    "[req]",
    "distinguished_name=dn",
    "x509_extensions=v3_req",
    "prompt=no",
    "[dn]",
    "CN=*.nicholasyan.site",
    "[v3_req]",
    "subjectAltName=DNS:*.nicholasyan.site,DNS:nicholasyan.site,DNS:example.com,IP:127.0.0.1",
  ].join("\n");
  const { writeFile } = await import("node:fs/promises");
  await writeFile(confPath, conf, "utf8");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "1",
      "-config",
      confPath,
    ],
    { stdio: "ignore" },
  );
  const [key, cert] = await Promise.all([readFile(keyPath, "utf8"), readFile(certPath, "utf8")]);
  return { key, cert };
}

async function loadPlaywright(): Promise<PlaywrightModule> {
  const candidates = [
    process.env.PLAYWRIGHT_MODULE,
    join(process.cwd(), "node_modules/playwright/index.mjs"),
    "/Users/ny/VSCode/voice-writer/node_modules/playwright/index.mjs",
  ].filter((entry): entry is string => Boolean(entry));

  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return (await import(pathToFileURL(candidate).href)) as PlaywrightModule;
    }
  }
  throw new Error("Playwright not found. Set PLAYWRIGHT_MODULE to a local playwright/index.mjs path.");
}

function readArg(argv: string[], flag: string): string | undefined {
  const index = argv.indexOf(flag);
  return index >= 0 ? argv[index + 1] : undefined;
}

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) {
    throw new Error(`E2E assertion failed: ${message}`);
  }
}

function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new Error(`E2E assertion failed: ${message} (actual=${String(actual)}, expected=${String(expected)})`);
  }
}

function renderMockKpiPage(): string {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>KPI Wall — Sign In</title>
    <style>
      :root { color-scheme: dark; }
      body {
        margin: 0;
        min-height: 100vh;
        display: grid;
        place-items: center;
        background: #111111;
        color: #ebebeb;
        font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif;
      }
      .card {
        width: 380px;
        padding: 24px;
        border: 1px solid #323232;
        border-radius: 10px;
        background: #181818;
        display: grid;
        gap: 14px;
      }
      .host { font-family: ui-monospace, Menlo, monospace; font-size: 12px; color: #4ade80; }
      h1 { margin: 0; font-size: 18px; }
      label { display: grid; gap: 6px; font-size: 12.5px; color: #a3a3a3; }
      input {
        height: 38px;
        padding: 0 12px;
        border: 1px solid #383838;
        border-radius: 7px;
        background: #111111;
        color: #ebebeb;
        font-family: ui-monospace, Menlo, monospace;
        font-size: 13px;
      }
      .meta {
        display: flex;
        align-items: center;
        justify-content: space-between;
        font-size: 12px;
        color: #9ca3af;
      }
      .badge {
        padding: 2px 8px;
        border-radius: 5px;
        border: 1px solid #323232;
        background: #222222;
        font-family: ui-monospace, Menlo, monospace;
        font-size: 11px;
      }
      .badge.ready {
        border-color: rgba(74, 222, 128, 0.35);
        background: rgba(34, 197, 94, 0.14);
        color: #4ade80;
      }
      button {
        height: 36px;
        border: 0;
        border-radius: 7px;
        background: #ebebeb;
        color: #111111;
        font-weight: 600;
        font-size: 13px;
      }
    </style>
  </head>
  <body>
    <main class="card">
      <div class="host">kpi.nicholasyan.site</div>
      <h1>KPI Wall Access</h1>
      <label for="kpi-token">
        KPI Wall Token
        <input id="kpi-token" name="token" type="password" placeholder="Enter token" autocomplete="off" />
      </label>
      <div class="meta">
        <span id="event-status">Waiting for token</span>
        <span id="state-badge" class="badge">Empty</span>
      </div>
      <button type="button">Unlock Dashboard</button>
    </main>
    <script>
      window.__reactState = "";
      window.__events = [];
      const input = document.getElementById("kpi-token");
      const status = document.getElementById("event-status");
      const badge = document.getElementById("state-badge");
      let tracked = "";
      input._valueTracker = {
        getValue() { return tracked; },
        setValue(v) { tracked = String(v); }
      };
      input.addEventListener("input", (e) => {
        window.__events.push("input");
        window.__reactState = e.target.value;
        status.textContent = "Controlled state updated (" + e.target.value.length + " chars)";
        badge.textContent = "Filled ••••" + e.target.value.slice(-4);
        badge.className = "badge ready";
      });
      input.addEventListener("change", () => {
        window.__events.push("change");
      });
    </script>
  </body>
</html>`;
}

function renderMockBlockedPage(): string {
  return `<!doctype html>
<html lang="en">
  <head><meta charset="utf-8" /><title>Example Domain</title></head>
  <body>
    <form>
      <input id="external-pass" type="password" placeholder="Password" />
    </form>
  </body>
</html>`;
}
