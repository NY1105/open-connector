import type { ChromeStorageArea } from "./chrome-types.ts";
import type { ExtensionSettings, VaultAuthMode } from "./types.ts";

import {
  DEFAULT_ALLOWED_DOMAINS,
  DEFAULT_CLIPBOARD_CLEAR_SECONDS,
  DEFAULT_VAULT_ORIGIN,
  KNOWN_DOMAINS,
  normalizeDomainPattern,
  normalizeVaultOrigin,
  sanitizeAllowedDomains,
} from "./domains.ts";

export const SYNC_SETTINGS_KEY = "vault_extension_settings_v1";
export const SESSION_BEARER_TOKEN_KEY = "vault_session_bearer_token_v1";

/** Strict whitelist of non-secret keys permitted in persistent `chrome.storage.sync`. */
export const ALLOWED_PERSISTENT_SETTING_FIELDS = new Set<keyof ExtensionSettings>([
  "vaultOrigin",
  "allowedDomains",
  "clipboardClearSeconds",
  "pinnedByHost",
  "knownDomainsSeeded",
  "autofillOnLoad",
]);

export interface StorageBackend {
  sync: ChromeStorageArea;
  session?: ChromeStorageArea;
}

/** Fallback in-memory token store if `chrome.storage.session` is unavailable in a test shim. */
let fallbackMemoryToken = "";

export function defaultExtensionSettings(): ExtensionSettings {
  return {
    vaultOrigin: DEFAULT_VAULT_ORIGIN,
    allowedDomains: [...DEFAULT_ALLOWED_DOMAINS],
    clipboardClearSeconds: DEFAULT_CLIPBOARD_CLEAR_SECONDS,
    pinnedByHost: {},
    knownDomainsSeeded: true,
    autofillOnLoad: true,
  };
}

export async function loadSettings(storage: StorageBackend = chrome.storage): Promise<ExtensionSettings> {
  const raw = await storage.sync.get(SYNC_SETTINGS_KEY);
  const stored = raw[SYNC_SETTINGS_KEY];
  return parseStoredSettings(stored);
}

export async function saveSettings(
  patch: Partial<ExtensionSettings>,
  storage: StorageBackend = chrome.storage,
): Promise<ExtensionSettings> {
  const current = await loadSettings(storage);
  const nextVaultOrigin =
    patch.vaultOrigin !== undefined
      ? (normalizeVaultOrigin(patch.vaultOrigin) ?? current.vaultOrigin)
      : current.vaultOrigin;
  const nextAllowedDomains =
    patch.allowedDomains !== undefined ? sanitizeAllowedDomains(patch.allowedDomains) : current.allowedDomains;
  const nextClipboardSeconds =
    patch.clipboardClearSeconds !== undefined
      ? normalizeClipboardClearSeconds(patch.clipboardClearSeconds)
      : current.clipboardClearSeconds;
  const nextPinned = patch.pinnedByHost !== undefined ? sanitizePinnedByHost(patch.pinnedByHost) : current.pinnedByHost;

  const sanitized: ExtensionSettings = {
    vaultOrigin: nextVaultOrigin,
    allowedDomains: nextAllowedDomains,
    clipboardClearSeconds: nextClipboardSeconds,
    pinnedByHost: nextPinned,
    knownDomainsSeeded: true,
    autofillOnLoad: patch.autofillOnLoad ?? current.autofillOnLoad,
  };

  await storage.sync.set({ [SYNC_SETTINGS_KEY]: sanitized });
  return sanitized;
}

export async function addAllowedDomain(
  rawPattern: string,
  storage: StorageBackend = chrome.storage,
): Promise<{ settings: ExtensionSettings; addedPattern: string | null }> {
  const normalized = normalizeDomainPattern(rawPattern);
  const current = await loadSettings(storage);
  if (!normalized) {
    return { settings: current, addedPattern: null };
  }
  const allowedDomains = sanitizeAllowedDomains([...current.allowedDomains, normalized]);
  const settings = await saveSettings({ allowedDomains }, storage);
  return { settings, addedPattern: normalized };
}

export async function togglePinnedKey(
  hostname: string,
  keyId: string,
  storage: StorageBackend = chrome.storage,
): Promise<ExtensionSettings> {
  const host = hostname.trim().toLowerCase().replace(/\.+$/, "");
  const current = await loadSettings(storage);
  if (!host) {
    return current;
  }
  const nextPinned = { ...current.pinnedByHost };
  if (nextPinned[host] === keyId) {
    delete nextPinned[host];
  } else {
    nextPinned[host] = keyId;
  }
  return saveSettings({ pinnedByHost: nextPinned }, storage);
}

/**
 * Read the optional bearer token from RAM-only `chrome.storage.session`.
 * Never reads from persistent disk storage (`sync` or `local`).
 */
export async function loadSessionToken(storage: StorageBackend = chrome.storage): Promise<string> {
  if (storage.session) {
    const data = await storage.session.get(SESSION_BEARER_TOKEN_KEY);
    const token = data[SESSION_BEARER_TOKEN_KEY];
    return typeof token === "string" ? token.trim() : "";
  }
  return fallbackMemoryToken;
}

/**
 * Store an optional bearer token strictly in RAM-only `chrome.storage.session`.
 * Cleared automatically when the browser closes; never written to disk.
 */
export async function saveSessionToken(token: string, storage: StorageBackend = chrome.storage): Promise<void> {
  const trimmed = token.trim();
  if (!trimmed) {
    await clearSessionToken(storage);
    return;
  }
  if (storage.session) {
    await storage.session.set({ [SESSION_BEARER_TOKEN_KEY]: trimmed });
    return;
  }
  fallbackMemoryToken = trimmed;
}

export async function clearSessionToken(storage: StorageBackend = chrome.storage): Promise<void> {
  fallbackMemoryToken = "";
  if (storage.session) {
    await storage.session.remove(SESSION_BEARER_TOKEN_KEY);
  }
}

export function detectTokenAuthMode(token: string): VaultAuthMode {
  const trimmed = token.trim();
  if (!trimmed) {
    return "cookie";
  }
  return trimmed.startsWith("oct_") ? "runtime_bearer" : "admin_bearer";
}

function parseStoredSettings(raw: unknown): ExtensionSettings {
  const defaults = defaultExtensionSettings();
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return defaults;
  }
  const record = raw as Record<string, unknown>;
  const vaultOrigin =
    typeof record.vaultOrigin === "string"
      ? (normalizeVaultOrigin(record.vaultOrigin) ?? defaults.vaultOrigin)
      : defaults.vaultOrigin;
  const allowedDomains = Array.isArray(record.allowedDomains)
    ? sanitizeAllowedDomains([
        ...record.allowedDomains.filter((item): item is string => typeof item === "string"),
        // Settings saved before the built-in domains existed would otherwise never receive them.
        ...(record.knownDomainsSeeded === true ? [] : KNOWN_DOMAINS.flatMap((site) => site.patterns)),
      ])
    : defaults.allowedDomains;
  const clipboardClearSeconds =
    typeof record.clipboardClearSeconds === "number"
      ? normalizeClipboardClearSeconds(record.clipboardClearSeconds)
      : defaults.clipboardClearSeconds;
  const pinnedByHost = sanitizePinnedByHost(record.pinnedByHost);

  return {
    vaultOrigin,
    allowedDomains,
    clipboardClearSeconds,
    pinnedByHost,
    knownDomainsSeeded: true,
    autofillOnLoad: typeof record.autofillOnLoad === "boolean" ? record.autofillOnLoad : defaults.autofillOnLoad,
  };
}

function normalizeClipboardClearSeconds(value: number): number {
  if (!Number.isFinite(value) || value <= 0) {
    return 0;
  }
  return Math.min(300, Math.max(5, Math.round(value)));
}

function sanitizePinnedByHost(raw: unknown): Record<string, string> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return {};
  }
  const result: Record<string, string> = {};
  for (const [host, keyId] of Object.entries(raw as Record<string, unknown>)) {
    const cleanHost = host.trim().toLowerCase().replace(/\.+$/, "");
    if (cleanHost && typeof keyId === "string" && keyId.includes("\0") && keyId.length <= 260) {
      result[cleanHost] = keyId;
    }
  }
  return result;
}
