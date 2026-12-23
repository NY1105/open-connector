import type { VaultAuthMode, VaultKeyIdentity, VaultKeyMetadata, VaultSecretValue } from "./types.ts";

import { detectTokenAuthMode } from "./storage.ts";

export interface VaultClientOptions {
  vaultOrigin: string;
  bearerToken?: string;
  fetcher?: typeof fetch;
}

export type VaultListResult =
  | { ok: true; mode: VaultAuthMode; keys: VaultKeyMetadata[] }
  | { ok: false; code: "auth_required" | "biometric_required" | "error"; message: string };

export type VaultRevealResult =
  | { ok: true; secret: VaultSecretValue }
  | { ok: false; code: "auth_required" | "biometric_required" | "error"; message: string };

/**
 * Fetch Vault key metadata (never plaintext) using either the browser's signed-in
 * Open Connector admin session cookie (`credentials: "include"`) or an optional RAM-only bearer token.
 */
export async function listVaultKeys(options: VaultClientOptions): Promise<VaultListResult> {
  const fetcher = options.fetcher ?? fetch;
  const token = options.bearerToken?.trim() ?? "";
  const mode = detectTokenAuthMode(token);

  try {
    if (mode === "runtime_bearer") {
      const response = await fetcher(`${options.vaultOrigin}/v1/actions/vault.list_keys`, {
        method: "POST",
        headers: {
          "authorization": `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ input: {} }),
        cache: "no-store",
      });
      if (!response.ok) {
        return classifyHttpFailure(response);
      }
      // `/v1/actions/*` returns the action output directly as `data`.
      const payload = (await response.json()) as { data?: { keys?: unknown } };
      return { ok: true, mode, keys: normalizeKeyList(payload.data?.keys) };
    }

    const headers: Record<string, string> = {};
    if (mode === "admin_bearer") {
      headers.authorization = `Bearer ${token}`;
    }

    const response = await fetcher(`${options.vaultOrigin}/api/vault/keys`, {
      method: "GET",
      credentials: mode === "cookie" ? "include" : "omit",
      headers,
      cache: "no-store",
    });

    if (!response.ok) {
      return classifyHttpFailure(response);
    }

    const payload = (await response.json()) as { items?: unknown };
    return { ok: true, mode, keys: normalizeKeyList(payload.items) };
  } catch (error) {
    return {
      ok: false,
      code: "error",
      message: formatNetworkError(error),
    };
  }
}

/**
 * Decrypt a single Vault key strictly on-demand in memory.
 * Never logs, caches, or persists the returned secret value.
 */
export async function revealVaultSecret(
  options: VaultClientOptions,
  key: VaultKeyIdentity,
): Promise<VaultRevealResult> {
  const fetcher = options.fetcher ?? fetch;
  const token = options.bearerToken?.trim() ?? "";
  const mode = detectTokenAuthMode(token);

  try {
    if (mode === "runtime_bearer") {
      const response = await fetcher(`${options.vaultOrigin}/v1/actions/vault.get_secret`, {
        method: "POST",
        headers: {
          "authorization": `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          input: {
            scope: key.scope,
            folder: key.folder,
            name: key.name,
          },
        }),
        cache: "no-store",
      });
      if (!response.ok) {
        return classifyHttpFailure(response);
      }
      const payload = (await response.json()) as { data?: VaultSecretValue };
      const secret = payload.data;
      if (!secret || typeof secret.value !== "string") {
        return { ok: false, code: "error", message: "Vault response missing secret value." };
      }
      return { ok: true, secret };
    }

    const headers: Record<string, string> = {
      "content-type": "application/json",
    };
    if (mode === "admin_bearer") {
      headers.authorization = `Bearer ${token}`;
    }

    const response = await fetcher(`${options.vaultOrigin}/api/vault/keys/reveal`, {
      method: "POST",
      credentials: mode === "cookie" ? "include" : "omit",
      headers,
      body: JSON.stringify({
        scope: key.scope,
        folder: key.folder,
        name: key.name,
      }),
      cache: "no-store",
    });

    if (!response.ok) {
      return classifyHttpFailure(response);
    }

    const payload = (await response.json()) as { item?: VaultSecretValue };
    if (!payload.item || typeof payload.item.value !== "string") {
      return { ok: false, code: "error", message: "Vault response missing secret value." };
    }
    return { ok: true, secret: payload.item };
  } catch (error) {
    return {
      ok: false,
      code: "error",
      message: formatNetworkError(error),
    };
  }
}

async function classifyHttpFailure(
  response: Response,
): Promise<{ ok: false; code: "auth_required" | "biometric_required" | "error"; message: string }> {
  let errorCode = "";
  let errorMessage = "";
  try {
    const body = (await response.json()) as { error?: { code?: string; message?: string } };
    errorCode = typeof body.error?.code === "string" ? body.error.code : "";
    errorMessage = typeof body.error?.message === "string" ? body.error.message : "";
  } catch {
    // Non-JSON error body.
  }

  if (response.status === 401 || response.status === 403) {
    return {
      ok: false,
      code: "auth_required",
      message: errorMessage || "Sign in to Open Connector Vault to access your keys.",
    };
  }

  if (response.status === 428 || errorCode === "vault_biometric_required") {
    return {
      ok: false,
      code: "biometric_required",
      message: errorMessage || "Touch ID / Face ID unlock required in Vault.",
    };
  }

  return {
    ok: false,
    code: "error",
    message: errorMessage || `Vault request failed (HTTP ${response.status}).`,
  };
}

function normalizeKeyList(raw: unknown): VaultKeyMetadata[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  const items: VaultKeyMetadata[] = [];
  for (const entry of raw) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      continue;
    }
    const record = entry as Record<string, unknown>;
    const name = typeof record.name === "string" ? record.name : "";
    const scope = record.scope === "personal" || record.scope === "work" ? record.scope : null;
    if (!name || !scope) {
      continue;
    }
    const provider =
      record.provider === "infisical" || record.provider === "doppler" ? record.provider : "cloudflare_vault";
    items.push({
      name,
      scope,
      folder: typeof record.folder === "string" ? record.folder : "",
      provider,
      updated_at: typeof record.updated_at === "string" ? record.updated_at : "",
      hint: typeof record.hint === "string" ? record.hint : "••••",
      description: typeof record.description === "string" ? record.description : undefined,
      key_provider: typeof record.key_provider === "string" ? record.key_provider : undefined,
      rotation_url: typeof record.rotation_url === "string" ? record.rotation_url : undefined,
    });
  }
  return items;
}

function formatNetworkError(error: unknown): string {
  if (error instanceof Error && error.message) {
    return `Cannot reach Vault server (${error.message}).`;
  }
  return "Cannot reach Vault server.";
}
