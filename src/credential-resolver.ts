import type { IConnectionStore, StoredLocalConnection } from "./connection-store.ts";
import type { ProviderHttpDispatchOptions } from "./core/provider-http-dispatch.ts";
import type { ResolvedCredential } from "./core/types.ts";
import type { IOAuthCredentialRefresher } from "./oauth/oauth-credential-refresh-service.ts";

import { ConnectionError } from "./connection-error.ts";
import { optionalRecord, optionalString } from "./core/cast.ts";
import { measureExecutionPhase } from "./core/execution-timing.ts";
import { isCrossRequestEndedPromiseError } from "./core/promise-cache.ts";
import { withProviderHttpDispatchResult } from "./providers/provider-runtime.ts";

type OAuthCredential = Extract<ResolvedCredential, { authType: "oauth2" }>;

interface CredentialResolverOptions {
  store: IConnectionStore;
  oauthCredentials?: IOAuthCredentialRefresher;
  providerHttpDispatch?: ProviderHttpDispatchOptions;
  keepAlive?: KeepAlive;
}

/** Lets work outlive the request that started it, on hosts that cancel a request when its client disconnects. */
export type KeepAlive = (work: Promise<unknown>) => void;

interface OAuthRefreshLease {
  owner: string;
  expiresAt: number;
}

interface LeasedOAuthRefresh {
  connection: StoredLocalConnection;
  /** The stored credential without its lease, so the lease never reaches a provider or a saved result. */
  spent: OAuthCredential;
}

const OAUTH_REFRESH_PERSIST_ATTEMPTS = 3;
/** Outlives the 30 second token request deadline, so a refresh still in flight is never taken over. */
const OAUTH_REFRESH_LEASE_MS = 60_000;
const OAUTH_REFRESH_WAIT_MS = 15_000;
const OAUTH_REFRESH_POLL_MS = 200;

/**
 * Lays a refresh result onto the connection's current credential. A refresh owns the token
 * fields and the metadata keys it changed; everything else on `current` belongs to whoever
 * bumped the revision and is kept.
 */
function mergeRefreshedOAuthCredential(
  current: OAuthCredential,
  spent: OAuthCredential,
  refreshed: OAuthCredential,
): OAuthCredential {
  const metadata = { ...current.metadata };
  for (const [key, value] of Object.entries(refreshed.metadata)) {
    if (JSON.stringify(value) !== JSON.stringify(spent.metadata[key])) metadata[key] = value;
  }
  // A successful refresh proves the authorization is live, so a concurrent refusal's mark is stale.
  delete metadata.oauthReauthRequired;
  delete metadata.oauthRefreshLease;
  return {
    ...current,
    accessToken: refreshed.accessToken,
    tokenType: refreshed.tokenType,
    expiresAt: refreshed.expiresAt,
    refreshToken: refreshed.refreshToken,
    providerSecret: refreshed.providerSecret,
    metadata,
  };
}

/** Resolves stored credentials and owns refresh coalescing and revision-safe persistence. */
export class CredentialResolver {
  private readonly store: IConnectionStore;
  private readonly oauthCredentials?: IOAuthCredentialRefresher;
  private readonly providerHttpDispatch?: ProviderHttpDispatchOptions;
  private readonly keepAlive?: KeepAlive;
  private readonly oauthCredentialRefreshes = new Map<string, Promise<OAuthCredential>>();
  private readonly disconnectingConnections = new Set<string>();

  constructor(options: CredentialResolverOptions) {
    this.store = options.store;
    this.oauthCredentials = options.oauthCredentials;
    this.providerHttpDispatch = options.providerHttpDispatch;
    this.keepAlive = options.keepAlive;
  }

  async resolve(connection: StoredLocalConnection): Promise<ResolvedCredential> {
    return connection.credential.authType === "oauth2"
      ? this.resolveOAuthCredential(connection, connection.credential)
      : connection.credential;
  }

  /** Read an active refresh before deleting its connection, so revocation can use the rotated token. */
  getPendingRefresh(connection: StoredLocalConnection): Promise<OAuthCredential> | undefined {
    const credential = connection.credential;
    return credential.authType === "oauth2"
      ? this.oauthCredentialRefreshes.get(oauthRefreshKey(connection.id, credential))
      : undefined;
  }

  /** Keep new refreshes out of a disconnect while allowing an existing refresh to finish. */
  async withDisconnect<T>(connectionId: string | undefined, work: () => Promise<T>): Promise<T> {
    if (!connectionId) return work();
    if (this.disconnectingConnections.has(connectionId))
      throw new ConnectionError("connection_changed", "The connection is being disconnected.");
    this.disconnectingConnections.add(connectionId);
    try {
      return await work();
    } finally {
      this.disconnectingConnections.delete(connectionId);
    }
  }

  private async resolveOAuthCredential(
    connection: StoredLocalConnection,
    credential: OAuthCredential,
  ): Promise<OAuthCredential> {
    if (this.disconnectingConnections.has(connection.id))
      throw new ConnectionError("connection_changed", "The connection is being disconnected.");
    const service = connection.service;
    if (credential.metadata.oauthReauthRequired === true) {
      throw reauthRequired(service);
    }
    if (!isOAuthCredentialExpired(credential)) {
      return credential;
    }

    if (!credential.refreshToken) {
      throw new ConnectionError(
        "oauth_token_expired",
        `${service} OAuth access token expired and no refresh token is available. Reconnect ${service}.`,
      );
    }

    const refresher = this.oauthCredentials;
    if (!refresher) {
      throw new ConnectionError(
        "oauth_refresh_unavailable",
        `${service} OAuth access token expired and this runtime cannot refresh it.`,
      );
    }

    return measureExecutionPhase("oauthRefreshMs", async () => {
      // Single-flight on the refresh token being spent, not the row revision: a single-use
      // (rotating) refresh token must reach the provider once even when an unrelated write
      // bumps the revision mid-refresh. A new authorization must refresh independently,
      // even when the provider reuses the same refresh token across reconnects.
      const refreshKey = oauthRefreshKey(connection.id, credential);
      const currentRefresh = this.oauthCredentialRefreshes.get(refreshKey);
      if (currentRefresh) {
        try {
          return await currentRefresh;
        } catch (error) {
          if (!isCrossRequestEndedPromiseError(error)) {
            throw error;
          }
          if (this.oauthCredentialRefreshes.get(refreshKey) === currentRefresh) {
            this.oauthCredentialRefreshes.delete(refreshKey);
          }
        }
      }

      const refresh = this.refreshOAuthCredential(connection, credential, refresher);
      this.oauthCredentialRefreshes.set(refreshKey, refresh);
      // A client that disconnects mid-refresh must not cancel it: the provider may already have spent the
      // single-use refresh token, and the next refresh would replay it and lose the whole grant.
      this.keepAlive?.(refresh.catch(() => undefined));
      try {
        return await refresh;
      } finally {
        if (this.oauthCredentialRefreshes.get(refreshKey) === refresh) {
          this.oauthCredentialRefreshes.delete(refreshKey);
        }
      }
    });
  }

  /**
   * Refresh under a lease stored in the connection row. The in-memory single-flight only covers one
   * instance; two Workers isolates spending the same single-use refresh token make the provider
   * revoke the whole grant.
   */
  private async refreshOAuthCredential(
    connection: StoredLocalConnection,
    credential: OAuthCredential,
    refresher: IOAuthCredentialRefresher,
  ): Promise<OAuthCredential> {
    const owner = crypto.randomUUID();
    try {
      const acquired = await this.acquireRefreshLease(connection, credential, owner);
      return "spent" in acquired ? await this.refreshLeasedCredential(acquired, refresher) : acquired;
    } catch (error) {
      // A successful refresh already saved the row without the lease.
      await this.releaseRefreshLease(connection, owner);
      throw error;
    }
  }

  /** Take the refresh lease, or return the credential another instance refreshed while this one waited. */
  private async acquireRefreshLease(
    connection: StoredLocalConnection,
    credential: OAuthCredential,
    owner: string,
  ): Promise<LeasedOAuthRefresh | OAuthCredential> {
    const deadline = Date.now() + OAUTH_REFRESH_WAIT_MS;
    while (true) {
      const selected = await this.store.get(connection.service, connection.connectionName);
      if (this.disconnectingConnections.has(connection.id)) {
        throw new ConnectionError("connection_changed", "The connection is being disconnected.");
      }
      if (
        selected?.source === "saas" ||
        selected?.id !== connection.id ||
        selected.credential.authType !== "oauth2" ||
        selected.credential.metadata.oauthAuthorizationId !== credential.metadata.oauthAuthorizationId
      ) {
        throw connectionChangedBeforeRefresh(connection.service);
      }
      const current = selected.credential;
      if (current.metadata.oauthReauthRequired === true) throw reauthRequired(connection.service);
      // Another request or instance finished this refresh after the caller read the row: use its tokens
      // instead of failing a healthy connection. The caller's copy was expired, so an unexpired row is
      // newer whether or not the provider rotated the refresh token. A reconnect carries a new
      // authorization and throws above.
      if (!isOAuthCredentialExpired(current)) return current;
      if (current.accessToken !== credential.accessToken || current.refreshToken !== credential.refreshToken) {
        throw connectionChangedBeforeRefresh(connection.service);
      }

      const lease = readOAuthRefreshLease(current);
      if (lease?.owner === owner) {
        return { connection: selected, spent: withoutOAuthRefreshLease(current) };
      }
      if (Date.now() >= deadline) {
        throw new ConnectionError(
          "oauth_token_refresh_failed",
          `Another ${connection.service} OAuth refresh is still in progress. Retry the action.`,
        );
      }
      if (!lease || lease.expiresAt <= Date.now()) {
        const oauthRefreshLease: OAuthRefreshLease = { owner, expiresAt: Date.now() + OAUTH_REFRESH_LEASE_MS };
        const claimed = await this.store.updateCredential(
          { ...selected, credential: { ...current, metadata: { ...current.metadata, oauthRefreshLease } } },
          true,
        );
        // The claim is decided by the revision fence; read the row again for the revision it was given.
        if (claimed) continue;
      }
      await new Promise((resolve) => setTimeout(resolve, OAUTH_REFRESH_POLL_MS * (1 + Math.random())));
    }
  }

  /** Free the lease early when this owner still holds it. Best effort: an unreleased lease expires. */
  private async releaseRefreshLease(connection: StoredLocalConnection, owner: string): Promise<void> {
    try {
      for (let attempt = 0; attempt < OAUTH_REFRESH_PERSIST_ATTEMPTS; attempt++) {
        const current = await this.store.get(connection.service, connection.connectionName);
        if (
          current?.source === "saas" ||
          current?.id !== connection.id ||
          current.credential.authType !== "oauth2" ||
          readOAuthRefreshLease(current.credential)?.owner !== owner ||
          (await this.store.updateCredential(
            { ...current, credential: withoutOAuthRefreshLease(current.credential) },
            true,
          ))
        ) {
          return;
        }
      }
    } catch {
      // The refresh outcome matters more than the cleanup, and the lease expiry covers it.
    }
  }

  private async refreshLeasedCredential(
    leased: LeasedOAuthRefresh,
    refresher: IOAuthCredentialRefresher,
  ): Promise<OAuthCredential> {
    const selected = leased.connection;
    const spent = leased.spent;
    const { id, revision, service, connectionName } = selected;
    let nextCredential: OAuthCredential;
    try {
      nextCredential = await withProviderHttpDispatchResult(
        { operation: "oauth", service, connectionId: id, connectionName },
        () => refresher.refresh(service, spent),
        this.providerHttpDispatch,
      );
    } catch (error) {
      if (error instanceof ConnectionError && error.code === "oauth_reauth_required") {
        // The revision fence prevents a late refusal from marking a replacement authorization as expired.
        await this.store.updateCredential(
          {
            id,
            revision,
            service,
            connectionName,
            credential: { ...spent, metadata: { ...spent.metadata, oauthReauthRequired: true } },
          },
          true,
        );
      }
      throw error;
    }
    // The provider has now spent the old refresh token. With rotating single-use refresh
    // tokens, discarding `nextCredential` loses the connection for good, so a lost
    // revision race re-reads the row and lands the refreshed token fields on the latest
    // revision, as long as that row still holds the credential this refresh spent.
    let target: StoredLocalConnection = { ...selected, source: "local", credential: nextCredential };
    for (let attempt = 0; attempt < OAUTH_REFRESH_PERSIST_ATTEMPTS; attempt++) {
      if (await this.store.updateCredential(target, true)) return target.credential as OAuthCredential;
      const current = await this.store.get(service, connectionName);
      if (
        current?.source === "saas" ||
        current?.id !== id ||
        current.credential.authType !== "oauth2" ||
        current.credential.refreshToken !== spent.refreshToken ||
        current.credential.metadata.oauthAuthorizationId !== spent.metadata.oauthAuthorizationId
      ) {
        break;
      }
      target = {
        ...current,
        credential: mergeRefreshedOAuthCredential(current.credential, spent, nextCredential),
      };
    }
    throw new ConnectionError(
      "connection_not_found",
      `${service} connection changed while its OAuth credential was refreshing. Retry the action.`,
    );
  }
}

function oauthRefreshKey(connectionId: string, credential: OAuthCredential): string {
  return JSON.stringify([connectionId, credential.refreshToken, credential.metadata.oauthAuthorizationId]);
}

function readOAuthRefreshLease(credential: OAuthCredential): OAuthRefreshLease | undefined {
  const lease = optionalRecord(credential.metadata.oauthRefreshLease);
  const owner = optionalString(lease?.owner);
  return owner && typeof lease?.expiresAt === "number" ? { owner, expiresAt: lease.expiresAt } : undefined;
}

function withoutOAuthRefreshLease(credential: OAuthCredential): OAuthCredential {
  const metadata = { ...credential.metadata };
  delete metadata.oauthRefreshLease;
  return { ...credential, metadata };
}

function reauthRequired(service: string): ConnectionError {
  return new ConnectionError("oauth_reauth_required", `OAuth authorization is no longer valid. Reconnect ${service}.`);
}

function connectionChangedBeforeRefresh(service: string): ConnectionError {
  return new ConnectionError(
    "connection_not_found",
    `${service} connection changed before its OAuth credential could refresh.`,
  );
}

export function isOAuthCredentialExpired(
  credential: Extract<ResolvedCredential, { authType: "oauth2" }>,
  refreshWindowMs = 60_000,
): boolean {
  if (!credential.expiresAt) {
    return false;
  }

  const expiresAt = Date.parse(credential.expiresAt);
  return Number.isFinite(expiresAt) && expiresAt <= Date.now() + refreshWindowMs;
}
