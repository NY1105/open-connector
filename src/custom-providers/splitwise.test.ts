import type { ExecutionContext, ResolvedCredential } from "../core/types.ts";

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  clearSplitwiseCsrfCache,
  normalizeSplitwiseSessionCookie,
  splitwise,
  splitwiseApiBaseUrl,
  splitwiseWebOrigin,
} from "./splitwise.ts";

function createApiKeyContext(apiKey = "sw-test-key"): ExecutionContext {
  const credential: ResolvedCredential = {
    authType: "api_key",
    apiKey,
    values: { apiKey },
    metadata: {},
    profile: { accountId: "1", displayName: "Test User", grantedScopes: [] },
  };
  return {
    getCredential: async (service) => (service === "splitwise" ? credential : undefined),
  };
}

function createSessionCookieContext(sessionCookie = "abc123--iv--mac"): ExecutionContext {
  const credential: ResolvedCredential = {
    authType: "custom_credential",
    values: { sessionCookie },
    metadata: { authMode: "session_cookie" },
    profile: { accountId: "1", displayName: "Test User", grantedScopes: [] },
  };
  return {
    getCredential: async (service) => (service === "splitwise" ? credential : undefined),
  };
}

describe("splitwise custom provider", () => {
  afterEach(() => {
    clearSplitwiseCsrfCache();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("validates an API key via GET /get_current_user and extracts user profile metadata", async () => {
    const fetcher = vi.fn<typeof fetch>(async () =>
      Response.json({
        user: {
          id: 4201,
          first_name: "Ada",
          last_name: "Lovelace",
          email: "ada@example.com",
          default_currency: "HKD",
          locale: "en",
        },
      }),
    );
    const mod = await splitwise.load();
    const result = await mod.credentialValidators!.apiKey!(
      { apiKey: "sw-secret", values: { apiKey: "sw-secret" } },
      { fetcher },
    );

    expect(fetcher).toHaveBeenCalledOnce();
    const [url, init] = fetcher.mock.calls[0]!;
    expect(String(url)).toBe(`${splitwiseApiBaseUrl}/get_current_user`);
    expect(new Headers(init?.headers).get("authorization")).toBe("Bearer sw-secret");
    expect(result).toEqual({
      profile: {
        accountId: "4201",
        displayName: "Ada Lovelace",
        email: "ada@example.com",
      },
      metadata: {
        validationEndpoint: "/get_current_user",
        defaultCurrency: "HKD",
        locale: "en",
      },
    });
  });

  it("rejects invalid Splitwise API keys during credential validation", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => Response.json({ error: "Invalid API key" }, { status: 401 }));
    const mod = await splitwise.load();
    await expect(
      mod.credentialValidators!.apiKey!({ apiKey: "bad", values: { apiKey: "bad" } }, { fetcher }),
    ).rejects.toMatchObject({
      status: 401,
      message: "Invalid API key",
    });
  });

  it("rejects validation when get_current_user response omits user.id", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => Response.json({ user: {} }));
    const mod = await splitwise.load();
    await expect(
      mod.credentialValidators!.apiKey!({ apiKey: "sw-key", values: { apiKey: "sw-key" } }, { fetcher }),
    ).rejects.toMatchObject({
      status: 502,
      message: "Splitwise get_current_user response is missing user.id",
    });
  });

  it("executes get_current_user, get_groups, get_group, get_friends, and get_expense", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const path = new URL(String(input)).pathname;
      if (path.endsWith("/get_current_user")) return Response.json({ user: { id: 1 } });
      if (path.endsWith("/get_groups")) return Response.json({ groups: [{ id: 10, name: "Home" }] });
      if (path.endsWith("/get_group/10")) return Response.json({ group: { id: 10, name: "Home" } });
      if (path.endsWith("/get_friends")) return Response.json({ friends: [{ id: 2, first_name: "Bob" }] });
      if (path.endsWith("/get_expense/99")) return Response.json({ expense: { id: 99, cost: "50.00" } });
      return new Response("not found", { status: 404 });
    });
    vi.stubGlobal("fetch", fetcher);

    const mod = await splitwise.load();
    const ctx = createApiKeyContext();

    expect(await mod.executors["splitwise.get_current_user"]!({}, ctx)).toEqual({
      ok: true,
      output: { user: { id: 1 } },
    });
    expect(await mod.executors["splitwise.get_groups"]!({}, ctx)).toEqual({
      ok: true,
      output: { groups: [{ id: 10, name: "Home" }] },
    });
    expect(await mod.executors["splitwise.get_group"]!({ id: 10 }, ctx)).toEqual({
      ok: true,
      output: { group: { id: 10, name: "Home" } },
    });
    expect(await mod.executors["splitwise.get_friends"]!({}, ctx)).toEqual({
      ok: true,
      output: { friends: [{ id: 2, first_name: "Bob" }] },
    });
    expect(await mod.executors["splitwise.get_expense"]!({ id: 99 }, ctx)).toEqual({
      ok: true,
      output: { expense: { id: 99, cost: "50.00" } },
    });
  });

  it("passes query parameters on get_expenses including updated_after, group_id=0, and pagination", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => Response.json({ expenses: [{ id: 101 }] }));
    vi.stubGlobal("fetch", fetcher);

    const mod = await splitwise.load();
    const result = await mod.executors["splitwise.get_expenses"]!(
      {
        group_id: 0,
        friend_id: 77,
        dated_after: "2026-01-01T00:00:00Z",
        updated_after: "2026-02-01T12:00:00Z",
        limit: 100,
        offset: 0,
      },
      createApiKeyContext(),
    );

    expect(result).toEqual({ ok: true, output: { expenses: [{ id: 101 }] } });
    const calledUrl = new URL(String(fetcher.mock.calls[0]![0]));
    expect(calledUrl.origin + calledUrl.pathname).toBe(`${splitwiseApiBaseUrl}/get_expenses`);
    expect(calledUrl.searchParams.get("group_id")).toBe("0");
    expect(calledUrl.searchParams.get("friend_id")).toBe("77");
    expect(calledUrl.searchParams.get("dated_after")).toBe("2026-01-01T00:00:00Z");
    expect(calledUrl.searchParams.get("updated_after")).toBe("2026-02-01T12:00:00Z");
    expect(calledUrl.searchParams.get("limit")).toBe("100");
    expect(calledUrl.searchParams.get("offset")).toBe("0");
  });

  it("serializes numeric cost and flattens users array on create_expense", async () => {
    const fetcher = vi.fn<typeof fetch>(async () =>
      Response.json({ expenses: [{ id: 500, description: "Dinner", cost: "120.50" }], errors: {} }),
    );
    vi.stubGlobal("fetch", fetcher);

    const mod = await splitwise.load();
    const result = await mod.executors["splitwise.create_expense"]!(
      {
        cost: 120.5,
        description: "Dinner",
        currency_code: "HKD",
        group_id: 10,
        users: [
          { user_id: 1, paid_share: 120.5, owed_share: "60.25" },
          { user_id: 2, paid_share: 0, owed_share: 60.25 },
        ],
      },
      createApiKeyContext(),
    );

    expect(result.ok).toBe(true);
    const [url, init] = fetcher.mock.calls[0]!;
    expect(String(url)).toBe(`${splitwiseApiBaseUrl}/create_expense`);
    expect(init?.method).toBe("POST");
    expect(JSON.parse(String(init?.body))).toEqual({
      cost: "120.50",
      description: "Dinner",
      currency_code: "HKD",
      group_id: 10,
      users__0__user_id: 1,
      users__0__paid_share: "120.50",
      users__0__owed_share: "60.25",
      users__1__user_id: 2,
      users__1__paid_share: "0.00",
      users__1__owed_share: "60.25",
    });
  });

  it("treats HTTP 200 responses with non-empty Splitwise errors as invalid_input", async () => {
    const fetcher = vi.fn<typeof fetch>(async () =>
      Response.json({
        expenses: [],
        errors: { base: ["Total owed shares do not match cost"] },
      }),
    );
    vi.stubGlobal("fetch", fetcher);

    const mod = await splitwise.load();
    const result = await mod.executors["splitwise.create_expense"]!(
      { cost: "50.00", description: "Lunch", split_equally: true, group_id: 10 },
      createApiKeyContext(),
    );

    expect(result).toMatchObject({
      ok: false,
      error: {
        code: "invalid_input",
        message: "Splitwise rejected request: Total owed shares do not match cost",
      },
    });
  });

  it("updates and deletes expenses and rejects delete_expense when success is false", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ expenses: [{ id: 500, description: "Updated" }], errors: {} }))
      .mockResolvedValueOnce(Response.json({ success: true }))
      .mockResolvedValueOnce(Response.json({ success: false, errors: { base: ["Already deleted"] } }));
    vi.stubGlobal("fetch", fetcher);

    const mod = await splitwise.load();
    const ctx = createApiKeyContext();

    const updated = await mod.executors["splitwise.update_expense"]!(
      { id: 500, description: "Updated", cost: "88.00" },
      ctx,
    );
    expect(updated.ok).toBe(true);
    expect(String(fetcher.mock.calls[0]![0])).toBe(`${splitwiseApiBaseUrl}/update_expense/500`);
    expect(JSON.parse(String(fetcher.mock.calls[0]![1]?.body))).toEqual({
      description: "Updated",
      cost: "88.00",
    });

    const deleted = await mod.executors["splitwise.delete_expense"]!({ id: 500 }, ctx);
    expect(deleted).toEqual({ ok: true, output: { success: true } });
    expect(String(fetcher.mock.calls[1]![0])).toBe(`${splitwiseApiBaseUrl}/delete_expense/500`);

    const failedDelete = await mod.executors["splitwise.delete_expense"]!({ id: 500 }, ctx);
    expect(failedDelete).toMatchObject({
      ok: false,
      error: {
        code: "invalid_input",
        message: "Splitwise rejected request: Already deleted",
      },
    });
  });

  it("restores a deleted expense and only accepts an explicit success flag", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ success: true }))
      .mockResolvedValueOnce(Response.json({ success: false }))
      .mockResolvedValueOnce(Response.json({}));
    vi.stubGlobal("fetch", fetcher);

    const mod = await splitwise.load();
    const undelete = mod.executors["splitwise.undelete_expense"]!;
    const ctx = createApiKeyContext();

    expect(await undelete({ id: 500 }, ctx)).toEqual({ ok: true, output: { success: true } });
    const [url, init] = fetcher.mock.calls[0]!;
    expect(String(url)).toBe(`${splitwiseApiBaseUrl}/undelete_expense/500`);
    expect(init?.method).toBe("POST");

    const failure = { ok: false, error: { code: "invalid_input", message: "Splitwise operation did not succeed" } };
    expect(await undelete({ id: 500 }, ctx)).toMatchObject(failure);
    expect(await undelete({ id: 500 }, ctx)).toMatchObject(failure);
  });

  it("lists comments for an expense by query parameter", async () => {
    const comments = [{ id: 1, content: "Does this include tax?", comment_type: "User" }];
    const fetcher = vi.fn<typeof fetch>(async () => Response.json({ comments }));
    vi.stubGlobal("fetch", fetcher);

    const mod = await splitwise.load();
    const result = await mod.executors["splitwise.get_comments"]!({ expense_id: 4193 }, createApiKeyContext());

    expect(result).toEqual({ ok: true, output: { comments } });
    const [url, init] = fetcher.mock.calls[0]!;
    expect(String(url)).toBe(`${splitwiseApiBaseUrl}/get_comments?expense_id=4193`);
    expect(init?.method).toBe("GET");
  });

  it("creates a comment with a session cookie and CSRF token", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input) =>
      String(input) === `${splitwiseWebOrigin}/`
        ? new Response('<meta name="csrf-token" content="comment-csrf" />')
        : Response.json({ comment: { id: 42, content: "Paid!" } }),
    );
    vi.stubGlobal("fetch", fetcher);

    const mod = await splitwise.load();
    const result = await mod.executors["splitwise.create_comment"]!(
      { expense_id: 5123, content: "Paid!" },
      createSessionCookieContext("comment-cookie"),
    );

    expect(result).toEqual({ ok: true, output: { comment: { id: 42, content: "Paid!" } } });
    const [url, init] = fetcher.mock.calls[1]!;
    expect(String(url)).toBe(`${splitwiseApiBaseUrl}/create_comment`);
    expect(init?.method).toBe("POST");
    expect(new Headers(init?.headers).get("x-csrf-token")).toBe("comment-csrf");
    expect(JSON.parse(String(init?.body))).toEqual({ expense_id: 5123, content: "Paid!" });
  });

  it("rejects invalid restore and comment input before calling Splitwise", async () => {
    const fetcher = vi.fn<typeof fetch>();
    vi.stubGlobal("fetch", fetcher);

    const mod = await splitwise.load();
    const ctx = createApiKeyContext();
    const results = await Promise.all([
      mod.executors["splitwise.undelete_expense"]!({ id: 0 }, ctx),
      mod.executors["splitwise.get_comments"]!({}, ctx),
      mod.executors["splitwise.create_comment"]!({ content: "Hi" }, ctx),
      mod.executors["splitwise.create_comment"]!({ expense_id: 1, content: "  " }, ctx),
    ]);

    for (const result of results) {
      expect(result).toMatchObject({ ok: false, error: { code: "invalid_input" } });
    }
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("maps HTTP 429 with Retry-After to rate_limited and forwards proxy calls with Bearer auth", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        Response.json({ error: "Rate limit exceeded" }, { status: 429, headers: { "retry-after": "15" } }),
      )
      .mockResolvedValueOnce(Response.json({ categories: [{ id: 1, name: "Utilities" }] }));
    vi.stubGlobal("fetch", fetcher);

    const mod = await splitwise.load();
    const ctx = createApiKeyContext("proxy-key");

    const rateLimited = await mod.executors["splitwise.get_friends"]!({}, ctx);
    expect(rateLimited).toMatchObject({
      ok: false,
      error: {
        code: "rate_limited",
        message: "Rate limit exceeded",
        details: {
          status: 429,
          details: { retryAfterSeconds: 15 },
        },
      },
    });

    const proxied = await mod.proxy!({ method: "GET", endpoint: "/get_categories" }, ctx);
    expect(proxied).toMatchObject({
      ok: true,
      response: {
        status: 200,
        data: { categories: [{ id: 1, name: "Utilities" }] },
      },
    });
    const [proxyUrl, proxyInit] = fetcher.mock.calls[1]!;
    expect(String(proxyUrl)).toBe(`${splitwiseApiBaseUrl}/get_categories`);
    expect(new Headers(proxyInit?.headers).get("authorization")).toBe("Bearer proxy-key");
  });

  it("normalizes raw _splitwise_session values and full Cookie headers safely", () => {
    expect(normalizeSplitwiseSessionCookie("tok123--iv--mac")).toBe("_splitwise_session=tok123--iv--mac");
    expect(normalizeSplitwiseSessionCookie("_splitwise_session=tok123--iv--mac")).toBe(
      "_splitwise_session=tok123--iv--mac",
    );
    expect(normalizeSplitwiseSessionCookie("Cookie: swdid=xyz; _splitwise_session=tok123--iv--mac")).toBe(
      "swdid=xyz; _splitwise_session=tok123--iv--mac",
    );
    expect(() => normalizeSplitwiseSessionCookie("other_cookie=abc")).toThrow("_splitwise_session");
    expect(() => normalizeSplitwiseSessionCookie("tok\r\nX-Injected: 1")).toThrow("newline");
  });

  it("validates a session cookie via customCredential and marks authMode=session_cookie", async () => {
    const fetcher = vi.fn<typeof fetch>(async () =>
      Response.json({
        user: {
          id: 9001,
          first_name: "Grace",
          last_name: "Hopper",
          email: "grace@example.com",
          default_currency: "HKD",
          locale: "en",
        },
      }),
    );
    const mod = await splitwise.load();
    const result = await mod.credentialValidators!.customCredential!(
      { values: { sessionCookie: "raw-session-token" } },
      { fetcher },
    );

    expect(fetcher).toHaveBeenCalledOnce();
    const [url, init] = fetcher.mock.calls[0]!;
    expect(String(url)).toBe(`${splitwiseApiBaseUrl}/get_current_user`);
    const headers = new Headers(init?.headers);
    expect(headers.get("cookie")).toBe("_splitwise_session=raw-session-token");
    expect(headers.get("x-requested-with")).toBe("XMLHttpRequest");
    expect(headers.get("authorization")).toBeNull();
    expect(result).toEqual({
      profile: {
        accountId: "9001",
        displayName: "Grace Hopper",
        email: "grace@example.com",
      },
      metadata: {
        validationEndpoint: "/get_current_user",
        defaultCurrency: "HKD",
        locale: "en",
        authMode: "session_cookie",
      },
    });
  });

  it("executes get_main_data, get_currencies, get_categories, and get_exchange_rates with session cookie without CSRF fetch", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const path = new URL(String(input)).pathname;
      if (path.endsWith("/get_main_data")) return Response.json({ user: { id: 1 }, groups: [], metadata: {} });
      if (path.endsWith("/get_currencies")) return Response.json({ currencies: [{ currency_code: "HKD", unit: "$" }] });
      if (path.endsWith("/get_categories")) return Response.json({ categories: [{ id: 1, name: "Utilities" }] });
      if (path.endsWith("/get_exchange_rates")) return Response.json({ rates: { HKD: 7.8 } });
      return new Response("not found", { status: 404 });
    });
    vi.stubGlobal("fetch", fetcher);

    const mod = await splitwise.load();
    const ctx = createSessionCookieContext("cookie-read-1");

    expect(await mod.executors["splitwise.get_main_data"]!({}, ctx)).toEqual({
      ok: true,
      output: { user: { id: 1 }, groups: [], metadata: {} },
    });
    expect(await mod.executors["splitwise.get_currencies"]!({}, ctx)).toEqual({
      ok: true,
      output: { currencies: [{ currency_code: "HKD", unit: "$" }] },
    });
    expect(await mod.executors["splitwise.get_categories"]!({}, ctx)).toEqual({
      ok: true,
      output: { categories: [{ id: 1, name: "Utilities" }] },
    });
    expect(await mod.executors["splitwise.get_exchange_rates"]!({}, ctx)).toEqual({
      ok: true,
      output: { rates: { HKD: 7.8 } },
    });
    expect(fetcher).toHaveBeenCalledTimes(4);
    expect(new Headers(fetcher.mock.calls[0]![1]?.headers).get("cookie")).toBe("_splitwise_session=cookie-read-1");
  });

  it("auto-fetches and caches X-CSRF-Token for session-cookie POST writes, and retries once if cached token gets 403", async () => {
    let csrfCounter = 0;
    let createCalls = 0;
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url === `${splitwiseWebOrigin}/`) {
        csrfCounter += 1;
        return new Response(
          `<html><head><meta name="csrf-token" content="csrf-token-${csrfCounter}" /></head></html>`,
          { status: 200, headers: { "content-type": "text/html" } },
        );
      }
      if (url === `${splitwiseApiBaseUrl}/create_expense`) {
        createCalls += 1;
        const token = new Headers(init?.headers).get("x-csrf-token");
        // Second write rejects stale cached token with 403, then succeeds after refresh.
        if (createCalls === 2 && token === "csrf-token-1") {
          return Response.json(
            { errors: { base: ["Invalid API Request: you do not have permission to perform that action"] } },
            { status: 403 },
          );
        }
        return Response.json({ expenses: [{ id: 700 + createCalls }], errors: {} });
      }
      return new Response("not found", { status: 404 });
    });
    vi.stubGlobal("fetch", fetcher);

    const mod = await splitwise.load();
    const ctx = createSessionCookieContext("cookie-write-1");

    // 1st POST: fetches CSRF #1, then posts expense.
    const first = await mod.executors["splitwise.create_expense"]!(
      { cost: "40.00", description: "Coffee", group_id: 10, split_equally: true },
      ctx,
    );
    expect(first).toEqual({ ok: true, output: { expenses: [{ id: 701 }], errors: {} } });
    expect(csrfCounter).toBe(1);

    const firstPostHeaders = new Headers(fetcher.mock.calls[1]![1]?.headers);
    expect(firstPostHeaders.get("cookie")).toBe("_splitwise_session=cookie-write-1");
    expect(firstPostHeaders.get("x-csrf-token")).toBe("csrf-token-1");
    expect(firstPostHeaders.get("origin")).toBe(splitwiseWebOrigin);
    expect(firstPostHeaders.get("referer")).toBe(`${splitwiseWebOrigin}/`);

    // 2nd POST: reuses cached CSRF #1 -> gets 403 -> auto-refreshes CSRF #2 -> retries and succeeds.
    const second = await mod.executors["splitwise.create_expense"]!(
      { cost: "55.00", description: "Ramen", group_id: 10, split_equally: true },
      ctx,
    );
    expect(second).toEqual({ ok: true, output: { expenses: [{ id: 703 }], errors: {} } });
    expect(csrfCounter).toBe(2);
    expect(createCalls).toBe(3);
  });

  it("reports clear 401 session-expired guidance when Splitwise rejects a stale session cookie", async () => {
    const fetcher = vi.fn<typeof fetch>(async () =>
      Response.json({ error: "Invalid API Request: you are not logged in" }, { status: 401 }),
    );
    vi.stubGlobal("fetch", fetcher);

    const mod = await splitwise.load();
    const result = await mod.executors["splitwise.get_current_user"]!({}, createSessionCookieContext("expired-tok"));
    expect(result).toMatchObject({
      ok: false,
      error: {
        code: "authorization_failed",
        message: expect.stringContaining("session cookie expired or invalid"),
      },
    });
  });

  it("proxies session-cookie GET and POST requests with Cookie and auto-fetched X-CSRF-Token", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url === `${splitwiseWebOrigin}/`) {
        return new Response(`<html><head><meta content="proxy-csrf-99" name="csrf-token"></head></html>`, {
          status: 200,
          headers: { "content-type": "text/html" },
        });
      }
      if (url === `${splitwiseApiBaseUrl}/get_main_data`) {
        return Response.json({ user: { id: 1 }, groups: [] });
      }
      if (url === `${splitwiseApiBaseUrl}/create_comment`) {
        return Response.json({ comment: { id: 42 } });
      }
      return new Response("not found", { status: 404 });
    });
    vi.stubGlobal("fetch", fetcher);

    const mod = await splitwise.load();
    const ctx = createSessionCookieContext("proxy-cookie-val");

    const getRes = await mod.proxy!({ method: "GET", endpoint: "/get_main_data" }, ctx);
    expect(getRes).toMatchObject({ ok: true, response: { status: 200, data: { user: { id: 1 }, groups: [] } } });
    const getHeaders = new Headers(fetcher.mock.calls[0]![1]?.headers);
    expect(getHeaders.get("cookie")).toBe("_splitwise_session=proxy-cookie-val");
    expect(getHeaders.get("x-csrf-token")).toBeNull();

    const postRes = await mod.proxy!(
      { method: "POST", endpoint: "/create_comment", body: { expense_id: 1, content: "paid!" } },
      ctx,
    );
    expect(postRes).toMatchObject({ ok: true, response: { status: 200, data: { comment: { id: 42 } } } });
    const postHeaders = new Headers(fetcher.mock.calls[2]![1]?.headers);
    expect(postHeaders.get("cookie")).toBe("_splitwise_session=proxy-cookie-val");
    expect(postHeaders.get("x-csrf-token")).toBe("proxy-csrf-99");
  });
});
