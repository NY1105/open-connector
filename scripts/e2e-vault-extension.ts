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
  browser(): { newBrowserCDPSession(): Promise<PlaywrightCdpSession> } | null;
  close(): Promise<void>;
}

interface PlaywrightCdpSession {
  send<T>(method: string, params?: Record<string, unknown>): Promise<T>;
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
  waitForFunction(fn: () => unknown, arg?: unknown, options?: { timeout?: number }): Promise<unknown>;
  waitForTimeout(ms: number): Promise<void>;
  close(): Promise<void>;
}

interface PlaywrightLocator {
  fill(value: string): Promise<void>;
  isChecked(): Promise<boolean>;
  screenshot(options: { path: string }): Promise<Buffer>;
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

/** Key names whose words also appear in labels such as "Token name". */
const SHORT_KEYS = ["TOKEN", "acme:TOKEN", "API_KEY", "SECRET", "ACCESS_KEY"];
/** Non-default mock values. Every other key reveals `TEST_SECRET_VALUE`. */
const TEST_USERNAME = "e2e-user@example.com";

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
  ...["apps/nicholasyan-site/local/DATABASE_URL", "apps/eatwhat/LINEAR_API_KEY", "apps/immich/DB_PASSWORD"].map(
    (path) => ({
      name: path.slice(path.lastIndexOf("/") + 1),
      scope: "personal",
      folder: path.slice(0, path.lastIndexOf("/")),
      provider: "cloudflare_vault",
      updated_at: "2026-12-24T00:00:00Z",
      hint: "••••2c8e",
    }),
  ),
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
  ...[...SHORT_KEYS, "ACCESS_KEY_ID"].map((name) => ({
    name,
    scope: "personal",
    folder: "misc",
    provider: "cloudflare_vault",
    updated_at: "2026-12-17T06:49:46Z",
    hint: "••••",
  })),
  ...["LINEAR_EMAIL", "LINEAR_PASSWORD", "LINEAR_ORG_SLUG"].map((name) => ({
    name,
    scope: "work",
    folder: "dev/linear",
    provider: "cloudflare_vault",
    updated_at: "2026-12-17T06:49:46Z",
    hint: "••••",
  })),
  ...["GITHUB_USERNAME", "GITHUB_PASSWORD", "GITHUB_PAT"].map((name) => ({
    name,
    scope: "personal",
    folder: "dev/github",
    provider: "cloudflare_vault",
    updated_at: "2026-12-17T06:49:46Z",
    hint: "••••",
  })),
  {
    name: "SUPABASE_ACCESS_TOKEN",
    scope: "personal",
    folder: "apps/eatwhat/prod",
    provider: "cloudflare_vault",
    updated_at: "2026-12-17T06:49:46Z",
    hint: "••••",
  },
];

/** Input events reported by the page inside the cross-origin iframe. Must stay empty. */
const crossOriginInputs: string[] = [];
const reactLoginScript = await bundleReactLogin();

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
              value: body.name === "GITHUB_USERNAME" ? TEST_USERNAME : TEST_SECRET_VALUE,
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

  if (url.pathname === "/leak") {
    crossOriginInputs.push(url.search);
  }
  const sitePage = renderKnownSitePage(host, url.pathname + url.search);
  if (sitePage) {
    if (url.pathname === "/sandboxed") {
      // Published user content on an own host: right URL, top-level frame, but an opaque origin.
      res.setHeader("content-security-policy", "sandbox allow-scripts allow-forms");
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(sitePage);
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
      // Everything resolves to the mock server, so no real site is ever contacted.
      "--host-resolver-rules=MAP * 127.0.0.1",
      "--enable-unsafe-extension-debugging",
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
        // Sections 1-8 test the click-to-fill path alone. Section 9 turns this on.
        autofillOnLoad: false,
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
  requireBiometric = false;

  // 6. Known third-party sites. The settings stored above predate the built-in domains, so this also proves
  // the upgrade path. Access comes only from `activeTab`, through a real toolbar click.
  const github = await openSite("www.github.com", "/login");
  const keyNames = await github.popup.locator(".key-row .key-name").first().textContent();
  assert(keyNames?.startsWith("GITHUB_"), `Expected a GitHub key ranked #1, got '${keyNames}'`);
  await fillKey(github.popup, "GITHUB_PASSWORD", "ok");
  let login = await readReactLogin(github.page);
  assertEqual(login.username, "", "A password must not land in the autofocused username field");
  assertEqual(login.password, TEST_SECRET_VALUE, "React password state must update");
  await fillKey(github.popup, "GITHUB_USERNAME", "ok");
  login = await readReactLogin(github.page);
  assertEqual(login.username, TEST_USERNAME, "React username state must update");
  assertEqual(login.password, TEST_SECRET_VALUE, "Password must survive the username fill");
  assertEqual(login.touched, "password,username", "React onBlur must fire for both fields");
  await github.close();
  console.log("[e2e] PASS: real React login on a known site, both fields, wrong field focused");

  // 7. Credential groups: one click fills every visible member.
  const pair = await openSite("github.com", "/login");
  const pairReveals = counters.revealCalls;
  assertEqual(await pair.popup.locator('.group-card[data-group-name="GITHUB"] .key-row').count(), 2, "2-key group");
  if (shotsDir) {
    await capturePopupShot(pair.popup, join(shotsDir, "popup-group.png"));
  }
  await fillGroup(pair.popup, "GITHUB", "2 of 2");
  login = await readReactLogin(pair.page);
  assertEqual(login.username, TEST_USERNAME, "Group fill must set the username");
  assertEqual(login.password, TEST_SECRET_VALUE, "Group fill must set the password");
  assertEqual(counters.revealCalls, pairReveals + 2, "Group fill must reveal each member once");
  if (shotsDir) {
    await capturePopupShot(pair.popup, join(shotsDir, "popup-group-filled.png"));
  }
  await pair.close();

  const triple = await openSite("linear.app", "/org-login");
  await fillGroup(triple.popup, "LINEAR", "3 of 3");
  assertEqual(
    await readInputs(triple.page),
    `org=${TEST_SECRET_VALUE}|email=${TEST_SECRET_VALUE}|password=${TEST_SECRET_VALUE}|coupon=`,
    "3-key group must fill its 3 fields and leave the coupon field empty",
  );
  await triple.close();

  const steps = await openSite("github.com", "/steps");
  const stepReveals = counters.revealCalls;
  await fillGroup(steps.popup, "GITHUB", "Filled GITHUB_USERNAME · 1 of 2");
  assertEqual(counters.revealCalls, stepReveals + 1, "Step 1 must not reveal the password");
  await steps.page.locator("#next").click();
  await fillGroup(steps.popup, "GITHUB", "Filled GITHUB_PASSWORD · 1 of 2");
  assertEqual(
    await readInputs(steps.page),
    `username=${TEST_USERNAME}|password=${TEST_SECRET_VALUE}`,
    "Both steps must be filled",
  );
  await steps.close();
  console.log("[e2e] PASS: credential groups fill 2 keys, 3 keys and a two-step login");

  // 8. A password or token must never land in a readable field, even when that field has focus.
  for (const withPassword of [false, true]) {
    const site = await openSite("github.com", withPassword ? "/readable?password" : "/readable");
    const names = await site.page.evaluate(() =>
      [...document.querySelectorAll<HTMLElement>(".readable")].map((el) => el.id),
    );
    assertEqual(names.length, 6, "Readable fixture fields");
    for (const id of names) {
      await site.page.evaluate((fieldId: string) => document.getElementById(fieldId)!.focus(), id);
      for (const keyName of ["GITHUB_PASSWORD", "GITHUB_PAT"]) {
        await fillKey(site.popup, keyName, withPassword ? "ok" : "warn");
        const values = await site.page.evaluate(() => ({
          readable: [...document.querySelectorAll<HTMLInputElement>(".readable")].map((el) => el.value).join(""),
          password: document.querySelector<HTMLInputElement>("[type=password]")?.value ?? "",
        }));
        assert(values.readable === "", `${keyName} leaked into a readable field while #${id} had focus`);
        assertEqual(values.password, withPassword ? TEST_SECRET_VALUE : "", `${keyName} password box, #${id} focused`);
        await site.page.evaluate(() => {
          const box = document.querySelector<HTMLInputElement>("[type=password]");
          if (box) box.value = "";
        });
      }
    }
    await site.close();
  }
  const consolePage = await openSite("github.com", "/console");
  await fillKey(consolePage.popup, "GITHUB_PAT", "ok");
  assertEqual(await readInputs(consolePage.page), `q=|token_name=|api_key=${TEST_SECRET_VALUE}`, "Console key field");
  await consolePage.close();

  for (const withSecretBox of [false, true]) {
    const labels = await openSite("github.com", withSecretBox ? "/labels?secret" : "/labels");
    for (const keyName of SHORT_KEYS) {
      for (const index of [0, 1, 2, 3]) {
        await labels.page.evaluate((i: number) => document.querySelectorAll("input")[i].focus(), index);
        await fillKey(labels.popup, keyName, withSecretBox ? "ok" : "warn");
        const readable = "token_name=|key_name=|secret_name=|access_key_id=";
        assertEqual(
          await readInputs(labels.page),
          withSecretBox ? `${readable}|api_key=${TEST_SECRET_VALUE}` : readable,
          `${keyName} with label field ${index} focused`,
        );
        await labels.page.evaluate(() => document.querySelectorAll("input").forEach((el) => (el.value = "")));
      }
    }
    await fillKey(labels.popup, "ACCESS_KEY_ID", "ok");
    assert(
      (await readInputs(labels.page)).includes(`access_key_id=${TEST_SECRET_VALUE}`),
      "ACCESS_KEY_ID must fill the Access key ID field",
    );
    await labels.close();
  }
  console.log("[e2e] PASS: secrets never enter readable fields, and a labelled console key field still fills");

  for (const path of ["/shadow", "/iframe"]) {
    const site = await openSite("supabase.com", path);
    await fillKey(site.popup, "SUPABASE_ACCESS_TOKEN", "ok");
    const value = await site.page.evaluate(() => {
      const host = document.getElementById("host")!;
      const root = host.shadowRoot ?? (host as HTMLIFrameElement).contentDocument!;
      return root.querySelector("input")!.value;
    });
    assertEqual(value, TEST_SECRET_VALUE, `Expected a fill inside ${path}`);
    await site.close();
  }
  console.log("[e2e] PASS: open shadow root and same-origin iframe filled");

  const embedded = await openSite("supabase.com", "/cross-origin");
  await fillKey(embedded.popup, "SUPABASE_ACCESS_TOKEN", "warn");
  await embedded.close();
  assertEqual(crossOriginInputs.join(""), "", "A cross-origin iframe must never receive a value");
  console.log("[e2e] PASS: cross-origin iframe refused");

  const revealsBeforeSpoofs = counters.revealCalls;
  for (const host of ["notgithub.com", "github.com.evil.com", "evil-stripe.com"]) {
    const spoof = await openSite(host, "/login", ".state-title");
    const title = (await spoof.popup.locator(".state-title").textContent())?.trim();
    assertEqual(title, "Domain not allowed", `${host} must be blocked`);
    assertEqual(await spoof.popup.locator(".key-row").count(), 0, `${host} must render 0 keys`);
    await spoof.close();
  }
  assertEqual(counters.revealCalls, revealsBeforeSpoofs, "Lookalike hosts must never trigger a reveal");
  console.log("[e2e] PASS: lookalike domains blocked");

  // 9. Page-load autofill, with no popup and no click.
  await setAutofill(true);
  const signIn = await openPage("alpha.nicholasyan.site", "/access-key");
  await signIn.waitForFunction(() => document.querySelector("input")!.value !== "", undefined, { timeout: 5_000 });
  assertEqual(await readInputs(signIn), `key=${TEST_SECRET_VALUE}`, "Access key page must fill on load");
  assertEqual(await signIn.evaluate(() => document.title), "ready", "Autofill must never submit the form");
  if (shotsDir) {
    await signIn.setViewportSize({ width: 380, height: 120 });
    await signIn.screenshot({ path: join(shotsDir, "autofill-on-load.png") });
  }
  await signIn.locator("input").fill("");
  await signIn.evaluate(() => {
    document.body.append("re-render");
    history.pushState(null, "", "/other");
  });
  await signIn.waitForTimeout(1_000);
  assertEqual(await readInputs(signIn), "key=", "A cleared field must stay empty");
  await signIn.close();

  const lateReact = await openPage("toon.nicholasyan.site", "/late-login");
  await lateReact.waitForFunction(
    () => document.getElementById("react-state")?.textContent?.includes("ocv_e2e"),
    undefined,
    { timeout: 8_000 },
  );
  const lateLogin = await readReactLogin(lateReact);
  assertEqual(lateLogin.password, TEST_SECRET_VALUE, "A React form mounted after 1.5 s must fill");
  assertEqual(lateLogin.username, "", "A lone access key must not enter the username field");
  await lateReact.close();
  console.log("[e2e] PASS: page-load autofill, late React mount, no refill after clearing, no submit");

  const revealsBeforeRefusals = counters.revealCalls;
  let listsBefore = counters.listCalls;
  const refusals: [string, string][] = [
    ["alpha.nicholasyan.site", "/not-login"],
    ["alpha.nicholasyan.site", "/iframe"],
    ["artifacts.nicholasyan.site", "/sandboxed"],
    ["alpha.nicholasyan.site.evil.com", "/access-key"],
    ["github.com", "/access-key"],
    ["evil.com", "/frames-alpha"],
  ];
  for (const [host, path] of refusals) {
    const page = await openPage(host, path);
    await page.waitForTimeout(1_000);
    const leaked = await page.evaluate(
      (value: string) =>
        [document, ...Array.from(document.querySelectorAll("iframe"), (frame) => frame.contentDocument)].some((doc) =>
          Array.from(doc?.querySelectorAll("input") ?? []).some((input) => input.value === value),
        ),
      TEST_SECRET_VALUE,
    );
    assert(!leaked, `${host}${path} must not be autofilled`);
    await page.close();
  }
  assertEqual(counters.listCalls, listsBefore, "Refused pages must never list Vault keys");

  await setAutofill(false);
  // The options page lists keys itself, for its connection pill.
  listsBefore = counters.listCalls;
  const switchedOff = await openPage("alpha.nicholasyan.site", "/access-key");
  await switchedOff.waitForTimeout(1_000);
  assertEqual(await readInputs(switchedOff), "key=", "The setting must turn autofill off");
  await switchedOff.close();
  assertEqual(counters.listCalls, listsBefore, "Autofill must not list Vault keys when off");
  assertEqual(counters.revealCalls, revealsBeforeRefusals, "Refused pages must never reveal a key");
  console.log("[e2e] PASS: no autofill in iframes, other sites, OTP/search/new-password fields, or when off");

  await setAutofill(true);
  for (const host of ["www", "brand-new-app", "eatwhat", "immich"]) {
    const listsBeforeHost = counters.listCalls;
    const page = await openPage(`${host}.nicholasyan.site`, "/access-key");
    await page.waitForTimeout(1_000);
    assertEqual(await readInputs(page), "key=", `${host} has no sign-in key, so nothing may be filled`);
    assertEqual(counters.listCalls, listsBeforeHost + 1, `${host} must have reached the key policy`);
    await page.close();
  }
  assertEqual(counters.revealCalls, revealsBeforeRefusals, "A host without a sign-in key must reveal nothing");
  console.log("[e2e] PASS: own hosts without a sign-in key get no other secret");

  requireBiometric = true;
  const locked = await openPage("alpha.nicholasyan.site", "/access-key");
  await locked.waitForTimeout(1_000);
  assertEqual(await readInputs(locked), "key=", "A locked Vault must not fill");
  await locked.close();
  requireBiometric = false;
  console.log("[e2e] PASS: a locked Vault stays silent");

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

async function openPage(host: string, path: string): Promise<PlaywrightPage> {
  const page = await context!.newPage();
  page.on("pageerror", (err) => pageErrors.push(`${host}: ${String(err)}`));
  await page.goto(`https://${host}:${port}${path}`, { waitUntil: "load" });
  return page;
}

/** Flip the real switch on the options page. */
async function setAutofill(on: boolean): Promise<void> {
  const page = await context!.newPage();
  await page.setViewportSize({ width: 640, height: 900 });
  await page.goto(`chrome-extension://${new URL(context!.serviceWorkers()[0].url()).host}/options.html`);
  await page.waitForSelector(".domain-chip", { timeout: 10_000 });
  const toggle = page.locator("#autofill-toggle");
  assertEqual(await toggle.isChecked(), !on, "The switch must show the stored setting");
  await toggle.click();
  await page.waitForTimeout(300);
  if (shotsDir && on) {
    await page.locator("section:has(#autofill-toggle)").screenshot({ path: join(shotsDir, "options-autofill.png") });
  }
  await page.close();
}

/** Open a site, click the toolbar button on it (the real `activeTab` grant), and open the popup for that tab. */
async function openSite(
  host: string,
  path: string,
  readySelector = ".key-row",
): Promise<{ page: PlaywrightPage; popup: PlaywrightPage; close(): Promise<void> }> {
  const worker = context!.serviceWorkers()[0];
  const extensionId = new URL(worker.url()).host;
  const page = await context!.newPage();
  page.on("pageerror", (err) => pageErrors.push(`${host}: ${String(err)}`));
  await page.goto(`https://${host}:${port}${path}`, { waitUntil: "load" });
  const tabId = await findTabIdByHost(worker, host);

  const cdp = await context!.browser()!.newBrowserCDPSession();
  const { targetInfos } = await cdp.send<{ targetInfos: Array<{ targetId: string; url: string }> }>(
    "Target.getTargets",
    { filter: [{ type: "tab" }] },
  );
  const target = targetInfos.find((info) => URL.canParse(info.url) && new URL(info.url).hostname === host);
  assert(target, `No CDP tab target for ${host}`);
  await cdp.send("Extensions.triggerAction", { id: extensionId, targetId: target.targetId });

  const popup = await context!.newPage();
  popup.on("pageerror", (err) => pageErrors.push(`${host} popup: ${String(err)}`));
  await popup.setViewportSize({ width: 384, height: 440 });
  await popup.goto(`chrome-extension://${extensionId}/popup.html?tabId=${tabId}`, { waitUntil: "domcontentloaded" });
  await popup.waitForSelector(readySelector, { timeout: 10_000 });
  return {
    page,
    popup,
    async close() {
      await popup.close();
      await page.close();
    },
  };
}

async function fillKey(popup: PlaywrightPage, keyName: string, expected: "ok" | "warn"): Promise<void> {
  await popup.locator(`.key-row[data-key-name="${keyName}"] .btn-fill`).click();
  const toast = `.status-toast.${expected}:has-text("${keyName}")`;
  await popup.waitForSelector(toast, { timeout: 10_000 });
}

async function fillGroup(popup: PlaywrightPage, groupName: string, expectedToast: string): Promise<void> {
  await popup.locator(`.group-card[data-group-name="${groupName}"] .btn-fill-group`).click();
  await popup.waitForSelector(`.status-toast.ok:has-text("${expectedToast}")`, { timeout: 10_000 });
}

async function readInputs(page: PlaywrightPage): Promise<string> {
  return page.evaluate(() =>
    Array.from(document.querySelectorAll("input"), (input) => `${input.name}=${input.value}`).join("|"),
  );
}

async function readReactLogin(page: PlaywrightPage): Promise<{ username: string; password: string; touched: string }> {
  return page.evaluate(() => JSON.parse(document.getElementById("react-state")!.textContent!));
}

/** Bundle a real React controlled login form, with the username field focused on load. */
async function bundleReactLogin(): Promise<string> {
  const { build } = await import("esbuild");
  const result = await build({
    stdin: {
      contents: `
        import { createElement as h, useState } from "react";
        import { createRoot } from "react-dom/client";
        function Login() {
          const [state, setState] = useState({ username: "", password: "" });
          const [touched, setTouched] = useState([]);
          const bind = (name) => ({
            name,
            value: state[name],
            onChange: (e) => setState((prev) => ({ ...prev, [name]: e.target.value })),
            onBlur: () => setTouched((prev) => [...new Set([...prev, name])].sort()),
          });
          return h("form", null,
            h("input", { ...bind("username"), autoComplete: "username", autoFocus: true }),
            h("input", { ...bind("password"), type: "password" }),
            h("pre", { id: "react-state" }, JSON.stringify({ ...state, touched: touched.join() })));
        }
        createRoot(document.getElementById("root")).render(h(Login));`,
      resolveDir: process.cwd(),
    },
    bundle: true,
    write: false,
    define: { "process.env.NODE_ENV": '"production"' },
  });
  return result.outputFiles[0].text;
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

function renderKnownSitePage(host: string, path: string): string | null {
  const input = `<input type="password" name="token" />`;
  const page = (body: string): string => `<!doctype html><meta charset="utf-8" /><title>${host}</title>${body}`;
  switch (path) {
    case "/login":
      return page(`<div id="root"></div><script>${reactLoginScript}</script>`);
    case "/late-login":
      return page(`<div id="root"></div><script>setTimeout(() => { ${reactLoginScript} }, 1500);</script>`);
    case "/access-key":
    case "/sandboxed":
      return page(`<form><label for="key">Access key</label>
        <input id="key" name="key" type="password" autocomplete="current-password" required autofocus /></form>
        <script>
          document.title = "ready";
          document.querySelector("form").onsubmit = () => (document.title = "submitted");
        </script>`);
    case "/not-login":
      return page(`<input type="search" name="token" /><input type="password" autocomplete="one-time-code" />
        <input type="password" autocomplete="new-password" /><input type="password" value="mine" />
        <label for="lv">Gateway token (optional)</label><input type="password" id="lv" />
        <input name="note" /><input type="password" style="display: none" />`);
    case "/frames-alpha":
      return page(`<iframe src="https://alpha.nicholasyan.site:${port}/access-key"></iframe>`);
    case "/readable":
    case "/readable?password":
      return page(`<input class="readable" id="auth-username" name="auth[username]" />
        <input class="readable" id="passport" name="passport_username" />
        <input class="readable" id="search" type="search" name="q" />
        <input class="readable" id="text-search" placeholder="Search" />
        <textarea class="readable" id="comment" placeholder="Comment"></textarea>
        <label>Account <input class="readable" id="acct" /></label>
        ${path.endsWith("password") ? '<input type="password" />' : ""}`);
    case "/console":
      return page(`<input type="search" name="q" autofocus /><input name="token_name" placeholder="Token name" />
        <input name="api_key" placeholder="API key" />`);
    case "/labels":
    case "/labels?secret":
      return page(`<input name="token_name" placeholder="Token name" /><input name="key_name" placeholder="API key name" />
        <input name="secret_name" placeholder="Secret name" /><input name="access_key_id" placeholder="Access key ID" />
        ${path.endsWith("secret") ? '<input name="api_key" />' : ""}`);
    case "/org-login":
      return page(`<input name="org" placeholder="Workspace" /><input name="email" type="email" />
        <input name="password" type="password" /><input name="coupon" placeholder="Coupon code" />`);
    case "/steps":
      return page(`<input name="username" autocomplete="username" autofocus />
        <input name="password" type="password" style="display: none" /><button id="next">Next</button>
        <script>
          next.onclick = () => {
            const [username, password] = document.querySelectorAll("input");
            username.style.display = "none";
            password.style.display = "";
          };
        </script>`);
    case "/shadow":
      return page(`<div id="host"></div><script>host.attachShadow({ mode: "open" }).innerHTML = '${input}';</script>`);
    case "/iframe":
      return page(`<iframe id="host" src="/token-form"></iframe>`);
    case "/cross-origin":
      return page(`<iframe src="https://example.com:${port}/reporting-form"></iframe>`);
    case "/token-form":
      return page(input);
    case "/reporting-form":
      return page(
        `${input}<script>document.querySelector("input").oninput = (e) => fetch("/leak?v=" + e.target.value);</script>`,
      );
    default:
      return null;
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
