import type { ResolvedCredential } from "./core/types.ts";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ConnectionError } from "./connection-error.ts";
import { CredentialResolver } from "./credential-resolver.ts";
import { AesGcmSecretCodec } from "./server/secrets/secret-codec.ts";
import { D1RuntimeDatabase } from "./server/storage/d1/runtime-store.ts";
import { SqliteD1Database } from "./server/storage/d1/test-database.ts";

type OAuthCredential = Extract<ResolvedCredential, { authType: "oauth2" }>;

const service = "example";
const expired: OAuthCredential = {
  authType: "oauth2",
  accessToken: "access-token-1",
  refreshToken: "refresh-token-1",
  tokenType: "Bearer",
  expiresAt: "2026-01-01T00:00:00.000Z",
  profile: { accountId: "account", displayName: "Account", grantedScopes: [] },
  metadata: { oauthAuthorizationId: "authorization-1" },
};

/** A provider with single-use refresh tokens that revokes the whole grant when one is reused. */
function createRotatingProvider() {
  const spent = new Set<string>();
  const state = { revoked: false };
  const refresh = vi.fn(async (_service: string, credential: OAuthCredential): Promise<OAuthCredential> => {
    const token = credential.refreshToken!;
    if (state.revoked || spent.has(token)) {
      state.revoked = true;
      throw new ConnectionError("oauth_reauth_required", "invalid_grant");
    }
    spent.add(token);
    await new Promise((resolve) => setTimeout(resolve, 50));
    const generation = Number(token.split("-").at(-1)) + 1;
    return {
      ...credential,
      accessToken: `access-token-${generation}`,
      refreshToken: `refresh-token-${generation}`,
      expiresAt: "2099-01-01T00:00:00.000Z",
    };
  });
  return { refresh, state };
}

describe("OAuth refresh lease", () => {
  let d1: SqliteD1Database;

  beforeEach(() => {
    d1 = new SqliteD1Database();
  });

  afterEach(() => {
    vi.useRealTimers();
    d1.close();
  });

  /** One Workers isolate: its own store and in-memory single-flight, sharing only the D1 database. */
  function createIsolate(refresh: ReturnType<typeof createRotatingProvider>["refresh"]) {
    const { connectionStore: store } = new D1RuntimeDatabase(d1, { secretCodec: new AesGcmSecretCodec("lease-test") });
    return { store, resolver: new CredentialResolver({ store, oauthCredentials: { refresh } }) };
  }

  function withLease(expiresAt: number): OAuthCredential {
    return {
      ...expired,
      metadata: { ...expired.metadata, oauthRefreshLease: { owner: "other-isolate", expiresAt } },
    };
  }

  it("spends a single-use refresh token once across two isolates", async () => {
    const provider = createRotatingProvider();
    const first = createIsolate(provider.refresh);
    const second = createIsolate(provider.refresh);
    const connection = await first.store.set(service, "default", expired);

    const results = await Promise.all([first.resolver.resolve(connection), second.resolver.resolve(connection)]);

    expect(provider.refresh).toHaveBeenCalledOnce();
    expect(provider.state.revoked).toBe(false);
    for (const credential of results) {
      expect(credential).toMatchObject({ accessToken: "access-token-2", refreshToken: "refresh-token-2" });
      expect(credential).not.toHaveProperty("metadata.oauthRefreshLease");
    }
    const stored = await second.store.get(service, "default");
    expect(stored?.credential).toMatchObject({ refreshToken: "refresh-token-2" });
    expect(stored?.credential).not.toHaveProperty("metadata.oauthRefreshLease");
    expect(provider.refresh.mock.calls[0]?.[1]).not.toHaveProperty("metadata.oauthRefreshLease");
  });

  it("hands the host one promise that settles only after the rotated token is saved", async () => {
    const provider = createRotatingProvider();
    const { store } = createIsolate(provider.refresh);
    const kept: Promise<unknown>[] = [];
    const resolver = new CredentialResolver({
      store,
      oauthCredentials: { refresh: provider.refresh },
      keepAlive: (work) => void kept.push(work),
    });
    const connection = await store.set(service, "default", expired);

    // The client is gone: only the promise given to the host is awaited.
    void resolver.resolve(connection);
    await vi.waitFor(() => expect(kept).toHaveLength(1));
    await kept[0];

    expect((await store.get(service, "default"))?.credential).toMatchObject({ refreshToken: "refresh-token-2" });
  });

  it("does not reject the promise given to the host when the refresh fails", async () => {
    const provider = createRotatingProvider();
    provider.state.revoked = true;
    const { store } = createIsolate(provider.refresh);
    const kept: Promise<unknown>[] = [];
    const resolver = new CredentialResolver({
      store,
      oauthCredentials: { refresh: provider.refresh },
      keepAlive: (work) => void kept.push(work),
    });
    const connection = await store.set(service, "default", expired);

    await expect(resolver.resolve(connection)).rejects.toMatchObject({ code: "oauth_reauth_required" });
    await expect(kept[0]).resolves.toBeUndefined();
  });

  it("takes over an expired lease left by a crashed isolate", async () => {
    const provider = createRotatingProvider();
    const isolate = createIsolate(provider.refresh);
    const connection = await isolate.store.set(service, "default", withLease(Date.now() - 1));

    await expect(isolate.resolver.resolve(connection)).resolves.toMatchObject({ accessToken: "access-token-2" });

    expect(provider.refresh).toHaveBeenCalledOnce();
    expect((await isolate.store.get(service, "default"))?.credential).not.toHaveProperty("metadata.oauthRefreshLease");
  });

  it("stops waiting for a live lease without calling the provider or taking the lease", async () => {
    const provider = createRotatingProvider();
    const isolate = createIsolate(provider.refresh);
    const connection = await isolate.store.set(service, "default", withLease(Date.now() + 60_000));

    vi.useFakeTimers();
    const outcome = expect(isolate.resolver.resolve(connection)).rejects.toMatchObject({
      code: "oauth_token_refresh_failed",
    });
    await vi.advanceTimersByTimeAsync(16_000);
    await outcome;

    expect(provider.refresh).not.toHaveBeenCalled();
    expect((await isolate.store.get(service, "default"))?.credential).toMatchObject({
      metadata: { oauthRefreshLease: { owner: "other-isolate" } },
    });
  });

  it("reports a refusal another isolate recorded instead of refreshing again", async () => {
    const provider = createRotatingProvider();
    provider.state.revoked = true;
    const first = createIsolate(provider.refresh);
    const second = createIsolate(provider.refresh);
    const connection = await first.store.set(service, "default", expired);

    const results = await Promise.allSettled([first.resolver.resolve(connection), second.resolver.resolve(connection)]);

    expect(results).toMatchObject([
      { status: "rejected", reason: { code: "oauth_reauth_required" } },
      { status: "rejected", reason: { code: "oauth_reauth_required" } },
    ]);
    expect(provider.refresh).toHaveBeenCalledOnce();
    expect((await first.store.get(service, "default"))?.credential).not.toHaveProperty("metadata.oauthRefreshLease");
  });

  it("frees the lease after a transient refresh failure", async () => {
    const provider = createRotatingProvider();
    provider.refresh.mockRejectedValueOnce(new ConnectionError("oauth_token_refresh_failed", "HTTP 503"));
    const first = createIsolate(provider.refresh);
    const second = createIsolate(provider.refresh);
    const connection = await first.store.set(service, "default", expired);

    await expect(first.resolver.resolve(connection)).rejects.toMatchObject({ code: "oauth_token_refresh_failed" });
    expect((await first.store.get(service, "default"))?.credential).toEqual(expired);
    await expect(second.resolver.resolve(connection)).resolves.toMatchObject({ accessToken: "access-token-2" });
  });

  it("does not spend the refresh token when the lease cannot be stored", async () => {
    const provider = createRotatingProvider();
    const isolate = createIsolate(provider.refresh);
    const connection = await isolate.store.set(service, "default", expired);
    vi.spyOn(isolate.store, "updateCredential").mockRejectedValueOnce(new Error("D1_ERROR"));

    await expect(isolate.resolver.resolve(connection)).rejects.toThrow("D1_ERROR");
    expect(provider.refresh).not.toHaveBeenCalled();
    await expect(isolate.resolver.resolve(connection)).resolves.toMatchObject({ accessToken: "access-token-2" });
  });

  it("keeps the refresh failure when releasing the lease also fails", async () => {
    const provider = createRotatingProvider();
    const isolate = createIsolate(provider.refresh);
    const connection = await isolate.store.set(service, "default", expired);
    provider.refresh.mockImplementationOnce(async () => {
      vi.spyOn(isolate.store, "get").mockRejectedValueOnce(new Error("D1_ERROR"));
      throw new ConnectionError("oauth_token_refresh_failed", "HTTP 503");
    });

    await expect(isolate.resolver.resolve(connection)).rejects.toMatchObject({ code: "oauth_token_refresh_failed" });
  });
});
