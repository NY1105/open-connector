import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough, Readable } from "node:stream";
import { afterEach, describe, expect, it } from "vitest";
import {
  buildSecretVariants,
  executeOcVaultCli,
  normalizeVaultOrigin,
  OcVaultError,
  parseOcVaultArgs,
  readSecretFromStdin,
  resolveOcVaultAdminConfig,
  resolveOcVaultConfig,
  SecretRedactor,
} from "./oc-vault-core.ts";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "oc-vault-test-"));
  tempDirs.push(dir);
  return dir;
}

function captureStream(): { stream: PassThrough; read: () => string } {
  const stream = new PassThrough();
  const chunks: Buffer[] = [];
  stream.on("data", (chunk: Buffer) => chunks.push(Buffer.from(chunk)));
  return {
    stream,
    read: () => Buffer.concat(chunks).toString("utf8"),
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("oc-vault argument parsing", () => {
  it("parses list command options cleanly", () => {
    expect(parseOcVaultArgs(["list", "--scope", "personal", "--folder", "/finance/pft/", "--json"])).toEqual({
      kind: "list",
      scope: "personal",
      folder: "finance/pft",
      json: true,
      origin: undefined,
    });
  });

  it("parses run command with multiple --env bindings and command args", () => {
    expect(
      parseOcVaultArgs([
        "run",
        "--scope",
        "work",
        "--env",
        "API_KEY=cloud/stripe",
        "--env=OTHER_KEY=ai/openai",
        "--",
        "sh",
        "-c",
        "echo ok",
      ]),
    ).toEqual({
      kind: "run",
      scope: "work",
      bindings: [
        { envVar: "API_KEY", keyName: "cloud/stripe" },
        { envVar: "OTHER_KEY", keyName: "ai/openai" },
      ],
      command: ["sh", "-c", "echo ok"],
      origin: undefined,
    });
    expect(
      parseOcVaultArgs([
        "run",
        "--scope",
        "personal",
        "--folder",
        "/apps/eatwhat/prod/",
        "--env",
        "DATABASE_URL",
        "--env",
        "DB_REPLICA=REPLICA_URL",
        "--",
        "node",
        "migrate.mjs",
      ]),
    ).toEqual({
      kind: "run",
      scope: "personal",
      folder: "apps/eatwhat/prod",
      bindings: [
        { envVar: "DATABASE_URL", keyName: "DATABASE_URL", folder: "apps/eatwhat/prod" },
        { envVar: "DB_REPLICA", keyName: "REPLICA_URL", folder: "apps/eatwhat/prod" },
      ],
      command: ["node", "migrate.mjs"],
      origin: undefined,
    });
  });

  it("rejects invalid scopes, bad env var names, and missing commands", () => {
    expect(() => parseOcVaultArgs(["run", "--scope", "staging", "--env", "A=b", "--", "true"])).toThrow(OcVaultError);
    expect(() => parseOcVaultArgs(["run", "--scope", "personal", "--env", "1BAD=b", "--", "true"])).toThrow(
      OcVaultError,
    );
    expect(() => parseOcVaultArgs(["run", "--scope", "personal", "--env", "GOOD=b"])).toThrow(OcVaultError);
    expect(() => parseOcVaultArgs(["run", "--scope", "personal", "--", "true"])).toThrow(OcVaultError);
  });
});

describe("oc-vault origin and config security", () => {
  it("allows https origins and loopback http, rejects remote cleartext http", () => {
    expect(normalizeVaultOrigin("https://open-connector.nicholasyan.site/")).toBe(
      "https://open-connector.nicholasyan.site",
    );
    expect(normalizeVaultOrigin("http://127.0.0.1:8787")).toBe("http://127.0.0.1:8787");
    expect(normalizeVaultOrigin("http://localhost:3000")).toBe("http://localhost:3000");
    expect(() => normalizeVaultOrigin("http://open-connector.example.com")).toThrow(/insecure origin/i);
  });

  it("refuses group/world-readable vault.json and accepts 0600 scoped tokens", () => {
    const dir = createTempDir();
    const cfgPath = join(dir, "vault.json");
    writeFileSync(
      cfgPath,
      JSON.stringify({
        origin: "https://vault.example.test",
        tokens: { personal: "oct_personal_token", work: "oct_work_token" },
      }),
      { mode: 0o644 },
    );
    chmodSync(cfgPath, 0o644);

    expect(() =>
      resolveOcVaultConfig({
        scope: "personal",
        configPath: cfgPath,
        env: {},
        homeDir: dir,
        platform: "darwin",
      }),
    ).toThrow(/0600/);

    chmodSync(cfgPath, 0o600);
    const personal = resolveOcVaultConfig({
      scope: "personal",
      configPath: cfgPath,
      env: {},
      homeDir: dir,
      platform: "darwin",
    });
    const work = resolveOcVaultConfig({
      scope: "work",
      configPath: cfgPath,
      env: {},
      homeDir: dir,
      platform: "darwin",
    });
    expect(personal.origin).toBe("https://vault.example.test");
    expect(personal.token).toBe("oct_personal_token");
    expect(work.token).toBe("oct_work_token");
  });
});

describe("SecretRedactor", () => {
  it("scrubs exact, URL-encoded (upper/lower), base64, base64url, and JSON-escaped variants", () => {
    const secret = "tok/abc+123=xyz!end";
    const redactor = new SecretRedactor([{ keyName: "demo/redaction-smoke", value: secret }]);

    const urlUpper = encodeURIComponent(secret);
    const urlLower = urlUpper.replace(/%[0-9A-F]{2}/g, (s) => s.toLowerCase());
    const b64 = Buffer.from(secret, "utf8").toString("base64");
    const b64Unpadded = b64.replace(/=+$/g, "");
    const b64Url = Buffer.from(secret, "utf8").toString("base64url");

    const sample = [
      `raw=${secret}`,
      `urlUpper=${urlUpper}`,
      `urlLower=${urlLower}`,
      `b64=${b64}`,
      `b64Unpadded=${b64Unpadded}`,
      `b64Url=${b64Url}`,
    ].join(" ");

    const scrubbed = redactor.redactString(sample);
    expect(scrubbed).toBe(
      [
        "raw=[REDACTED:demo/redaction-smoke]",
        "urlUpper=[REDACTED:demo/redaction-smoke]",
        "urlLower=[REDACTED:demo/redaction-smoke]",
        "b64=[REDACTED:demo/redaction-smoke]",
        "b64Unpadded=[REDACTED:demo/redaction-smoke]",
        "b64Url=[REDACTED:demo/redaction-smoke]",
      ].join(" "),
    );
    for (const variant of buildSecretVariants(secret)) {
      expect(scrubbed).not.toContain(variant);
    }
  });

  it("scrubs secrets split across 1-byte streaming chunks and overlapping prefix secrets", () => {
    const shortSecret = "SECRET_A";
    const longSecret = "SECRET_A_EXTENDED_99";
    const redactor = new SecretRedactor([
      { keyName: "short_key", value: shortSecret },
      { keyName: "long_key", value: longSecret },
    ]);

    const input = `prefix ${longSecret} middle ${shortSecret} 中文🚀 ${Buffer.from(longSecret).toString("base64")} end`;
    const session = redactor.createStreamScrubber();
    const rawBytes = Buffer.from(input, "utf8");
    let output = "";
    // Feed 1 byte at a time to stress both UTF-8 decoding and cross-chunk secret matching.
    for (let i = 0; i < rawBytes.length; i += 1) {
      output += session.push(rawBytes.subarray(i, i + 1));
    }
    output += session.flush();

    expect(output).toBe("prefix [REDACTED:long_key] middle [REDACTED:short_key] 中文🚀 [REDACTED:long_key] end");
    expect(output).not.toContain(shortSecret);
    expect(output).not.toContain(longSecret);
  });
});

describe("executeOcVaultCli end-to-end", () => {
  it("lists only key metadata (stripping any unexpected value) and supports --folder filter", async () => {
    const stdout = captureStream();
    const stderr = captureStream();

    const fetcher = async (url: string | URL): Promise<Response> => {
      expect(String(url)).toBe("https://vault.test/v1/actions/vault.list_keys");
      return new Response(
        JSON.stringify({
          ok: true,
          data: {
            scope: "personal",
            keys: [
              {
                name: "PFT_INGEST_TOKEN",
                scope: "personal",
                folder: "finance/pft",
                provider: "cloudflare_vault",
                updated_at: "2026-12-17T04:00:00.000Z",
                hint: "••••abcd",
                value: "SHOULD_NEVER_BE_PRINTED",
              },
              {
                name: "OPENAI_API_KEY",
                scope: "personal",
                folder: "ai/providers",
                provider: "cloudflare_vault",
                updated_at: "2026-12-17T04:00:00.000Z",
                hint: "••••9999",
              },
            ],
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    const code = await executeOcVaultCli(["list", "--scope", "personal", "--folder", "finance", "--json"], {
      stdout: stdout.stream,
      stderr: stderr.stream,
      env: { OC_VAULT_TOKEN: "oct_test_personal", OC_VAULT_ORIGIN: "https://vault.test" },
      homeDir: createTempDir(),
      fetcher,
    });

    expect(code).toBe(0);
    expect(stderr.read()).toBe("");
    const text = stdout.read();
    expect(text).not.toContain("SHOULD_NEVER_BE_PRINTED");
    const parsed = JSON.parse(text) as { items: Array<{ name: string; folder: string }> };
    expect(parsed.items).toHaveLength(1);
    expect(parsed.items[0].name).toBe("PFT_INGEST_TOKEN");
    expect(parsed.items[0].folder).toBe("finance/pft");
  });

  it("injects secret into child env, redacts stdout + stderr (raw, URL-encoded, base64), and preserves exit code", async () => {
    const secretValue = "oc_synthetic/secret+value=2026!demo";
    const stdout = captureStream();
    const stderr = captureStream();

    const fetcher = async (url: string | URL, init?: RequestInit): Promise<Response> => {
      expect(String(url)).toBe("https://vault.test/v1/actions/vault.get_secret");
      const body = JSON.parse(String(init?.body ?? "{}")) as { input?: { scope?: string; name?: string } };
      expect(body.input).toEqual({ scope: "personal", name: "demo/redaction-smoke" });
      return new Response(
        JSON.stringify({
          ok: true,
          data: {
            name: "demo/redaction-smoke",
            scope: "personal",
            value: secretValue,
            provider: "cloudflare_vault",
            updated_at: "2026-12-17T04:00:00.000Z",
            hint: "••••demo",
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } },
      );
    };

    const script = [
      'const v = process.env.TEST_TOKEN || "";',
      'console.log("inside_len=" + v.length + " leaked=" + v);',
      'console.log("url=" + encodeURIComponent(v) + " b64=" + Buffer.from(v).toString("base64"));',
      'console.error("err_leaked=" + v);',
      "process.exit(42);",
    ].join(" ");

    const code = await executeOcVaultCli(
      ["run", "--scope", "personal", "--env", "TEST_TOKEN=demo/redaction-smoke", "--", process.execPath, "-e", script],
      {
        stdout: stdout.stream,
        stderr: stderr.stream,
        env: { ...process.env, OC_VAULT_TOKEN: "oct_test_personal", OC_VAULT_ORIGIN: "https://vault.test" },
        homeDir: createTempDir(),
        fetcher,
      },
    );

    expect(code).toBe(42);
    const outText = stdout.read();
    const errText = stderr.read();
    expect(outText).toContain(`inside_len=${secretValue.length} leaked=[REDACTED:demo/redaction-smoke]`);
    expect(outText).toContain("url=[REDACTED:demo/redaction-smoke] b64=[REDACTED:demo/redaction-smoke]");
    expect(errText).toContain("err_leaked=[REDACTED:demo/redaction-smoke]");
    expect(outText).not.toContain(secretValue);
    expect(errText).not.toContain(secretValue);
  });

  it("refuses a value with a null byte without echoing it in the spawn error", async () => {
    const secretValue = "oc_synthetic-abc\0def";
    const stdout = captureStream();
    const stderr = captureStream();
    const code = await executeOcVaultCli(
      ["run", "--scope", "personal", "--env", "TEST_TOKEN=demo/nul", "--", process.execPath, "-e", "0"],
      {
        stdout: stdout.stream,
        stderr: stderr.stream,
        env: { ...process.env, OC_VAULT_TOKEN: "oct_test_personal", OC_VAULT_ORIGIN: "https://vault.test" },
        homeDir: createTempDir(),
        fetcher: async () =>
          Response.json({ ok: true, data: { name: "demo/nul", scope: "personal", value: secretValue } }),
      },
    );

    expect(code).toBe(1);
    expect(stderr.read()).toBe(
      "oc-vault: Secret 'demo/nul' contains a null byte and cannot be passed as an environment variable.\n",
    );
    expect(stdout.read()).toBe("");
  });

  it("reports 403 scope isolation errors clearly without running the child command", async () => {
    const stdout = captureStream();
    const stderr = captureStream();

    const fetcher = async (): Promise<Response> =>
      new Response(
        JSON.stringify({
          ok: false,
          errorCode: "vault_scope_forbidden",
          message: "Token is bound to scope 'personal' and cannot access scope 'work'.",
        }),
        { status: 403, headers: { "Content-Type": "application/json" } },
      );

    const code = await executeOcVaultCli(
      ["run", "--scope", "work", "--env", "WORK_KEY=stripe/live", "--", "sh", "-c", "echo SHOULD_NOT_RUN"],
      {
        stdout: stdout.stream,
        stderr: stderr.stream,
        env: { OC_VAULT_TOKEN: "oct_personal_only", OC_VAULT_ORIGIN: "https://vault.test" },
        homeDir: createTempDir(),
        fetcher,
      },
    );

    expect(code).toBe(1);
    expect(stdout.read()).toBe("");
    expect(stderr.read()).toContain("403 vault_scope_forbidden");
  });

  it("supports --folder shorthand and multi-env/multi-host inline paths with distinct redaction labels", async () => {
    const devSecret = "postgres://dev_user:dev_secret_111@localhost/eatwhat";
    const prodSecret = "postgres://prod_user:prod_secret_222@db.neon.tech/eatwhat";
    const hostSecret = "board_host_secret_mba_ny_333";

    const stdout = captureStream();
    const stderr = captureStream();

    const fetcher = async (_url: string | URL, init?: RequestInit): Promise<Response> => {
      const body = JSON.parse(String(init?.body ?? "{}")) as {
        input?: { scope?: string; folder?: string; name?: string };
      };
      const key = body.input?.folder ? `${body.input.folder}/${body.input.name}` : body.input?.name;
      const map: Record<string, { folder: string; name: string; value: string }> = {
        "apps/eatwhat/dev/DATABASE_URL": { folder: "apps/eatwhat/dev", name: "DATABASE_URL", value: devSecret },
        "apps/eatwhat/prod/DATABASE_URL": { folder: "apps/eatwhat/prod", name: "DATABASE_URL", value: prodSecret },
        "board/hosts/mba-ny/BOARD_OWNER_KEY": {
          folder: "board/hosts/mba-ny",
          name: "BOARD_OWNER_KEY",
          value: hostSecret,
        },
      };
      const match = key ? map[key] : undefined;
      if (!match) {
        return new Response(JSON.stringify({ ok: false, errorCode: "vault_secret_not_found", message: "Not found" }), {
          status: 404,
        });
      }
      return new Response(
        JSON.stringify({
          ok: true,
          data: {
            ...match,
            scope: "personal",
            provider: "cloudflare_vault",
            updated_at: "2026-12-17T05:00:00.000Z",
            hint: "••••0000",
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } },
      );
    };

    // 1. Folder + shorthand `--env BOARD_OWNER_KEY`
    const hostCode = await executeOcVaultCli(
      [
        "run",
        "--scope",
        "personal",
        "--folder",
        "board/hosts/mba-ny",
        "--env",
        "BOARD_OWNER_KEY",
        "--",
        process.execPath,
        "-e",
        'console.log("len=" + process.env.BOARD_OWNER_KEY.length + " val=" + process.env.BOARD_OWNER_KEY)',
      ],
      {
        stdout: stdout.stream,
        stderr: stderr.stream,
        env: { ...process.env, OC_VAULT_TOKEN: "oct_test_personal", OC_VAULT_ORIGIN: "https://vault.test" },
        homeDir: createTempDir(),
        fetcher,
      },
    );
    expect(hostCode).toBe(0);
    expect(stdout.read()).toContain(`len=${hostSecret.length} val=[REDACTED:board/hosts/mba-ny/BOARD_OWNER_KEY]`);

    // 2. Two envs of the SAME key name in one invocation via inline `folder/name` paths
    const multiOut = captureStream();
    const multiErr = captureStream();
    const multiCode = await executeOcVaultCli(
      [
        "run",
        "--scope",
        "personal",
        "--env",
        "DEV_DB=apps/eatwhat/dev/DATABASE_URL",
        "--env",
        "PROD_DB=apps/eatwhat/prod/DATABASE_URL",
        "--",
        process.execPath,
        "-e",
        'console.log("dev=" + process.env.DEV_DB + " prod=" + process.env.PROD_DB)',
      ],
      {
        stdout: multiOut.stream,
        stderr: multiErr.stream,
        env: { ...process.env, OC_VAULT_TOKEN: "oct_test_personal", OC_VAULT_ORIGIN: "https://vault.test" },
        homeDir: createTempDir(),
        fetcher,
      },
    );
    expect(multiCode).toBe(0);
    expect(multiOut.read().trim()).toBe(
      "dev=[REDACTED:apps/eatwhat/dev/DATABASE_URL] prod=[REDACTED:apps/eatwhat/prod/DATABASE_URL]",
    );
  });
});

describe("oc-vault put", () => {
  const SECRET = "dummy-test-secret-Qx7mZ";
  const HINT = SECRET.slice(-4);
  const env = { OC_VAULT_ADMIN_TOKEN: "admin_test_token", OC_VAULT_ORIGIN: "https://vault.test" };

  function mockApi(existing: Array<{ name: string; folder: string }>) {
    const calls: Array<{ method: string; url: string; body?: string; auth?: string }> = [];
    const fetcher = async (url: string | URL, init?: RequestInit): Promise<Response> => {
      const method = init?.method ?? "GET";
      calls.push({
        method,
        url: String(url),
        body: typeof init?.body === "string" ? init.body : undefined,
        auth: (init?.headers as Record<string, string> | undefined)?.Authorization,
      });
      if (method === "GET") {
        return Response.json({ items: existing.map((item) => ({ ...item, scope: "personal", hint: "••••1111" })) });
      }
      // The real server echoes a hint (last 4 chars of the value): the CLI must never print it.
      return Response.json({ item: { name: "K", scope: "personal", folder: "f", hint: `••••${HINT}` } });
    };
    return { calls, fetcher };
  }

  async function runPut(argv: string[], stdinText: string, existing: Array<{ name: string; folder: string }> = []) {
    const stdout = captureStream();
    const stderr = captureStream();
    const api = mockApi(existing);
    const code = await executeOcVaultCli(["put", ...argv], {
      stdout: stdout.stream,
      stderr: stderr.stream,
      env,
      homeDir: createTempDir(),
      fetcher: api.fetcher,
      stdin: Readable.from([stdinText]),
    });
    return { code, out: stdout.read(), err: stderr.read(), calls: api.calls };
  }

  it("parses both target forms, including nested folders", () => {
    expect(
      parseOcVaultArgs(["put", "work/apps/talent-summoner/prod/STRIPE_KEY", "--description", "d", "--if-absent"]),
    ).toEqual({
      kind: "put",
      scope: "work",
      folder: "apps/talent-summoner/prod",
      name: "STRIPE_KEY",
      description: "d",
      ifAbsent: true,
      meta: {},
      origin: undefined,
    });
    expect(parseOcVaultArgs(["put", "--scope", "personal", "--folder", "/board/hosts/x/", "BOARD_KEY"])).toMatchObject({
      scope: "personal",
      folder: "board/hosts/x",
      name: "BOARD_KEY",
    });
  });

  it("refuses --value, -v, KEY=value and extra positionals with a stdin-only message", () => {
    for (const argv of [
      ["put", "personal/f/K", "--value", SECRET],
      ["put", "personal/f/K", `--value=${SECRET}`],
      ["put", "personal/f/K", "-v", SECRET],
      ["put", `personal/f/K=${SECRET}`],
      ["put", "personal/f/K", SECRET],
    ]) {
      let message = "";
      try {
        parseOcVaultArgs(argv);
      } catch (error) {
        message = (error as Error).message;
      }
      expect(message).toMatch(/stdin only/);
      expect(message).not.toContain(SECRET);
    }
  });

  it("reads stdin, strips exactly one trailing newline, and rejects empty values", async () => {
    const sink = captureStream().stream;
    expect(await readSecretFromStdin(Readable.from([`${SECRET}\n`]) as never, sink)).toBe(SECRET);
    expect(await readSecretFromStdin(Readable.from([`${SECRET}\r\n`]) as never, sink)).toBe(SECRET);
    expect(await readSecretFromStdin(Readable.from([`${SECRET}\n\n`]) as never, sink)).toBe(`${SECRET}\n`);
    await expect(readSecretFromStdin(Readable.from(["\n"]) as never, sink)).rejects.toThrow(/Empty/);
    await expect(readSecretFromStdin(Readable.from(["   \n"]) as never, sink)).rejects.toThrow(/Empty/);
  });

  it("prompts without echo on a TTY", async () => {
    const tty = Object.assign(new PassThrough(), { isTTY: true, setRawMode: () => tty }) as unknown as PassThrough & {
      isTTY: boolean;
    };
    const prompt = captureStream();
    const pending = readSecretFromStdin(tty as never, prompt.stream);
    tty.write(`${SECRET}x\u007f\r`);
    expect(await pending).toBe(SECRET);
    expect(prompt.read()).not.toContain(SECRET);
  });

  it("creates a new key, sends the admin bearer + body, and leaks neither value nor hint", async () => {
    const result = await runPut(["personal/board/hosts/h/BOARD_KEY", "--description", "board key"], `${SECRET}\n`);
    expect(result.code).toBe(0);
    expect(result.out).toBe("created: personal/board/hosts/h/BOARD_KEY\n");
    const put = result.calls.find((call) => call.method === "PUT");
    expect(put?.url).toBe("https://vault.test/api/vault/keys");
    expect(put?.auth).toBe("Bearer admin_test_token");
    expect(JSON.parse(put?.body ?? "{}")).toEqual({
      scope: "personal",
      folder: "board/hosts/h",
      name: "BOARD_KEY",
      value: SECRET,
      description: "board key",
    });
    for (const text of [result.out, result.err]) {
      expect(text).not.toContain(SECRET);
      expect(text).not.toContain(HINT);
    }
  });

  it("prints updated for an existing key; --if-absent skips the PUT and exits 3", async () => {
    const existing = [{ name: "BOARD_KEY", folder: "board/hosts/h" }];
    const updated = await runPut(["personal/board/hosts/h/BOARD_KEY"], SECRET, existing);
    expect(updated.code).toBe(0);
    expect(updated.out).toBe("updated: personal/board/hosts/h/BOARD_KEY\n");

    const skipped = await runPut(["personal/board/hosts/h/BOARD_KEY", "--if-absent"], SECRET, existing);
    expect(skipped.code).toBe(3);
    expect(skipped.out).toBe("exists (skipped): personal/board/hosts/h/BOARD_KEY\n");
    expect(skipped.calls.some((call) => call.method === "PUT")).toBe(false);

    // Same name in another folder is not "existing".
    const other = await runPut(["personal/other/BOARD_KEY", "--if-absent"], SECRET, existing);
    expect(other.out).toBe("created: personal/other/BOARD_KEY\n");
  });

  it("makes no network call for an empty value and leaks nothing on API errors", async () => {
    const empty = await runPut(["personal/f/K"], "\n");
    expect(empty.code).toBe(2);
    expect(empty.calls).toHaveLength(0);

    const stderr = captureStream();
    const code = await executeOcVaultCli(["put", "personal/f/K"], {
      stdout: captureStream().stream,
      stderr: stderr.stream,
      env,
      homeDir: createTempDir(),
      fetcher: async () =>
        Response.json({ error: { code: "unauthorized", message: "Admin token rejected." } }, { status: 401 }),
      stdin: Readable.from([SECRET]),
    });
    expect(code).toBe(1);
    expect(stderr.read()).toContain("unauthorized");
    expect(stderr.read()).not.toContain(SECRET);
  });

  it("fails clearly without an admin token and rejects a non-0600 vault.json; never reads ~/.claude.json", () => {
    const home = createTempDir();
    // A runtime token and a ~/.claude.json open-connector entry must NOT be used as admin auth.
    writeFileSync(
      join(home, ".claude.json"),
      JSON.stringify({ mcpServers: { "open-connector": { headers: { Authorization: "Bearer claude_json_token" } } } }),
    );
    expect(() => resolveOcVaultAdminConfig({ env: { OC_VAULT_TOKEN: "oct_runtime" }, homeDir: home })).toThrow(
      /OC_VAULT_ADMIN_TOKEN.*adminToken/,
    );

    const cfgPath = join(home, "vault.json");
    writeFileSync(cfgPath, JSON.stringify({ adminToken: "file_admin_token" }), { mode: 0o644 });
    chmodSync(cfgPath, 0o644);
    expect(() =>
      resolveOcVaultAdminConfig({ env: {}, homeDir: home, configPath: cfgPath, platform: "darwin" }),
    ).toThrow(/0600/);
    chmodSync(cfgPath, 0o600);
    expect(resolveOcVaultAdminConfig({ env: {}, homeDir: home, configPath: cfgPath, platform: "darwin" }).token).toBe(
      "file_admin_token",
    );
    expect(
      resolveOcVaultAdminConfig({
        env: { OC_VAULT_ADMIN_TOKEN: "env_wins" },
        homeDir: home,
        configPath: cfgPath,
        platform: "darwin",
      }).token,
    ).toBe("env_wins");
  });
});

describe("oc-vault expiry metadata (put flags, meta, expiring)", () => {
  const SECRET = "dummy-expiry-secret-Kp4wR";
  const HINT = SECRET.slice(-4);
  const env = { OC_VAULT_ADMIN_TOKEN: "admin_test_token", OC_VAULT_ORIGIN: "https://vault.test" };

  function mockApi(items: Array<Record<string, unknown>> = []) {
    const calls: Array<{ method: string; url: string; body?: string }> = [];
    const fetcher = async (url: string | URL, init?: RequestInit): Promise<Response> => {
      const method = init?.method ?? "GET";
      calls.push({ method, url: String(url), body: typeof init?.body === "string" ? init.body : undefined });
      if (method === "GET") {
        // The real server includes the masked hint: no command may print it.
        return Response.json({ items: items.map((item) => ({ hint: `••••${HINT}`, ...item })) });
      }
      return Response.json({ item: { name: "K", scope: "personal", folder: "f", hint: `••••${HINT}` } });
    };
    return { calls, fetcher };
  }

  async function run(argv: string[], api: ReturnType<typeof mockApi>, stdinText = "") {
    const stdout = captureStream();
    const stderr = captureStream();
    const code = await executeOcVaultCli(argv, {
      stdout: stdout.stream,
      stderr: stderr.stream,
      env,
      homeDir: createTempDir(),
      fetcher: api.fetcher,
      stdin: Readable.from([stdinText]),
    });
    const out = stdout.read();
    const err = stderr.read();
    for (const text of [out, err]) {
      expect(text).not.toContain(SECRET);
      expect(text).not.toContain(HINT);
    }
    return { code, out, err };
  }

  it("sends --expires, --provider and --rotation-url with put", async () => {
    const api = mockApi();
    const result = await run(
      [
        "put",
        "personal/billing/STRIPE_KEY",
        "--expires",
        "2027-03-01",
        "--provider=stripe",
        "--rotation-url",
        "https://dashboard.stripe.com/apikeys",
      ],
      api,
      SECRET,
    );
    expect(result.code).toBe(0);
    const put = api.calls.find((call) => call.method === "PUT");
    expect(JSON.parse(put?.body ?? "{}")).toEqual({
      scope: "personal",
      folder: "billing",
      name: "STRIPE_KEY",
      value: SECRET,
      expires_at: "2027-03-01",
      provider: "stripe",
      rotation_url: "https://dashboard.stripe.com/apikeys",
    });
  });

  it("rejects a bad --expires or a non-https --rotation-url before any network call", () => {
    expect(() => parseOcVaultArgs(["put", "personal/f/K", "--expires", "03/01/2027"])).toThrow(/YYYY-MM-DD/);
    expect(() => parseOcVaultArgs(["put", "personal/f/K", "--rotation-url", "http://x.test"])).toThrow(/https/);
    expect(() => parseOcVaultArgs(["meta", "personal/f/K"])).toThrow(/at least one/);
    expect(() => parseOcVaultArgs(["expiring", "--days", "-1"])).toThrow(/whole number/);
    expect(() => parseOcVaultArgs(["expiring", "--scope", "staging"])).toThrow(/personal/);
  });

  it("meta PATCHes metadata only, never a value, and 'none' clears a field", async () => {
    const api = mockApi();
    const result = await run(
      ["meta", "work/apps/ts/GITHUB_PAT", "--expires", "2027-01-15", "--provider", "none", "--rotation-url", "none"],
      api,
    );
    expect(result.code).toBe(0);
    expect(result.out).toBe("meta updated: work/apps/ts/GITHUB_PAT\n");
    expect(api.calls).toHaveLength(1);
    expect(api.calls[0].method).toBe("PATCH");
    expect(api.calls[0].url).toBe("https://vault.test/api/vault/keys/meta");
    expect(JSON.parse(api.calls[0].body ?? "{}")).toEqual({
      scope: "work",
      folder: "apps/ts",
      name: "GITHUB_PAT",
      expires_at: "2027-01-15",
      provider: null,
      rotation_url: null,
    });
  });

  it("expiring lists keys within --days soonest-first, including expired ones, with no hint", async () => {
    const now = Date.now();
    const inDays = (days: number) => new Date(now + days * 86_400_000).toISOString();
    const api = mockApi([
      { scope: "personal", folder: "a", name: "LATER", expires_at: inDays(20.5), key_provider: "github" },
      { scope: "work", folder: "", name: "GONE", expires_at: inDays(-2.5) },
      { scope: "personal", folder: "b", name: "SOON", expires_at: inDays(3.5), rotation_url: "https://x.test/r" },
      { scope: "personal", folder: "c", name: "FAR", expires_at: inDays(90) },
      { scope: "personal", folder: "d", name: "NONE" },
    ]);
    const json = await run(["expiring", "--days", "30", "--json"], api);
    expect(json.code).toBe(0);
    const parsed = JSON.parse(json.out) as { days: number; items: Array<Record<string, unknown>> };
    expect(parsed.days).toBe(30);
    expect(parsed.items.map((item) => [item.name, item.days_left])).toEqual([
      ["GONE", -2],
      ["SOON", 4],
      ["LATER", 21],
    ]);
    expect(parsed.items[2]).toMatchObject({ provider: "github", rotation_url: null });
    expect(parsed.items.every((item) => !("hint" in item))).toBe(true);
    expect(api.calls[0].url).toBe("https://vault.test/api/vault/keys");

    const table = await run(["expiring", "--days", "7", "--scope", "personal"], api);
    expect(api.calls[1].url).toBe("https://vault.test/api/vault/keys?scope=personal");
    expect(table.out).toContain("personal/b/SOON");
    expect(table.out).not.toContain("LATER");
  });
});
