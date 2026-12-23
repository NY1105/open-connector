import type { FieldMatch, FieldRequest } from "./dom-filler.ts";
import type {
  BackgroundRequest,
  CopyKeyResult,
  FillKeysResult,
  PopupState,
  SettingsResponse,
  TargetFieldSummary,
  VaultKeyIdentity,
} from "./types.ts";

import { injectedFillFields } from "./dom-filler.ts";
import { matchAllowedDomain, parseTabLocation } from "./domains.ts";
import {
  addAllowedDomain,
  clearSessionToken,
  detectTokenAuthMode,
  loadSessionToken,
  loadSettings,
  saveSessionToken,
  saveSettings,
  togglePinnedKey,
} from "./storage.ts";
import { listVaultKeys, revealVaultSecret } from "./vault-client.ts";

chrome.runtime.onMessage.addListener((rawMessage, sender, sendResponse) => {
  // Accept messages strictly from our own extension pages (popup / options).
  if (sender.id && sender.id !== chrome.runtime.id) {
    sendResponse({ ok: false, code: "error", message: "Untrusted message sender." });
    return false;
  }

  const request = rawMessage as BackgroundRequest;
  void handleBackgroundRequest(request)
    .then((result) => sendResponse(result))
    .catch((error: unknown) => {
      const message = error instanceof Error ? error.message : "Unexpected extension error.";
      sendResponse({ ok: false, code: "error", message });
    });

  return true;
});

async function handleBackgroundRequest(request: BackgroundRequest): Promise<unknown> {
  switch (request.type) {
    case "GET_POPUP_STATE":
      return getPopupState(request.tabId);
    case "FILL_KEYS":
      return fillKeysInTab(request.tabId, request.hostname, request.keys);
    case "COPY_KEY":
      return copyKeyOnDemand(request.key);
    case "ADD_ALLOWED_DOMAIN":
      return addAllowedDomain(request.pattern);
    case "TOGGLE_PIN_KEY": {
      const settings = await togglePinnedKey(request.hostname, request.keyId);
      return { ok: true, pinnedKeyId: settings.pinnedByHost[request.hostname.toLowerCase()] ?? null };
    }
    case "GET_SETTINGS":
      return getSettingsState();
    case "SAVE_SETTINGS": {
      const settings = await saveSettings(request.settings);
      const token = await loadSessionToken();
      return {
        settings,
        hasSessionToken: Boolean(token),
        sessionTokenMode: detectTokenAuthMode(token),
      } satisfies SettingsResponse;
    }
    case "SET_SESSION_TOKEN": {
      await saveSessionToken(request.token);
      return getSettingsState();
    }
    case "CLEAR_SESSION_TOKEN": {
      await clearSessionToken();
      return getSettingsState();
    }
    case "CHECK_CONNECTION": {
      const settings = await loadSettings();
      const token = await loadSessionToken();
      return listVaultKeys({ vaultOrigin: settings.vaultOrigin, bearerToken: token });
    }
    default:
      return { ok: false, code: "error", message: "Unknown message type." };
  }
}

async function getSettingsState(): Promise<SettingsResponse> {
  const [settings, token] = await Promise.all([loadSettings(), loadSessionToken()]);
  return {
    settings,
    hasSessionToken: Boolean(token),
    sessionTokenMode: detectTokenAuthMode(token),
  };
}

async function resolveTargetTab(explicitTabId?: number): Promise<{ id: number; url?: string } | null> {
  if (typeof explicitTabId === "number") {
    try {
      const tab = await chrome.tabs.get(explicitTabId);
      if (typeof tab.id === "number") {
        return { id: tab.id, url: tab.url };
      }
    } catch {
      return null;
    }
  }
  const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const active = tabs[0];
  if (!active || typeof active.id !== "number") {
    return null;
  }
  return { id: active.id, url: active.url };
}

async function getPopupState(explicitTabId?: number): Promise<PopupState> {
  const [settings, token, tab] = await Promise.all([
    loadSettings(),
    loadSessionToken(),
    resolveTargetTab(explicitTabId),
  ]);

  const location = parseTabLocation(tab?.url);
  if (!tab || !location) {
    return {
      tabId: tab?.id ?? null,
      tabUrl: tab?.url ?? null,
      hostname: null,
      allowed: false,
      matchedRule: null,
      targetField: null,
      vaultOrigin: settings.vaultOrigin,
      authState: { status: "ready", mode: detectTokenAuthMode(token) },
      keys: [],
      pinnedKeyId: null,
      clipboardClearSeconds: settings.clipboardClearSeconds,
    };
  }

  const matchedRule = matchAllowedDomain(location.hostname, settings.allowedDomains);
  const allowed = matchedRule !== null;

  // Never query Vault keys or inject any inspection script when the tab's domain is not allowlisted.
  if (!allowed) {
    return {
      tabId: tab.id,
      tabUrl: tab.url ?? null,
      hostname: location.hostname,
      allowed: false,
      matchedRule: null,
      targetField: null,
      vaultOrigin: settings.vaultOrigin,
      authState: { status: "ready", mode: detectTokenAuthMode(token) },
      keys: [],
      pinnedKeyId: null,
      clipboardClearSeconds: settings.clipboardClearSeconds,
    };
  }

  const [keysResult, targetField] = await Promise.all([
    listVaultKeys({ vaultOrigin: settings.vaultOrigin, bearerToken: token }),
    inspectTabTargetField(tab.id),
  ]);

  const pinnedKeyId = settings.pinnedByHost[location.hostname] ?? null;

  if (!keysResult.ok) {
    return {
      tabId: tab.id,
      tabUrl: tab.url ?? null,
      hostname: location.hostname,
      allowed: true,
      matchedRule,
      targetField,
      vaultOrigin: settings.vaultOrigin,
      authState:
        keysResult.code === "auth_required"
          ? { status: "auth_required", message: keysResult.message }
          : keysResult.code === "biometric_required"
            ? { status: "biometric_required", message: keysResult.message }
            : { status: "error", message: keysResult.message },
      keys: [],
      pinnedKeyId,
      clipboardClearSeconds: settings.clipboardClearSeconds,
    };
  }

  return {
    tabId: tab.id,
    tabUrl: tab.url ?? null,
    hostname: location.hostname,
    allowed: true,
    matchedRule,
    targetField,
    vaultOrigin: settings.vaultOrigin,
    authState: { status: "ready", mode: keysResult.mode },
    keys: keysResult.keys,
    pinnedKeyId,
    clipboardClearSeconds: settings.clipboardClearSeconds,
  };
}

async function inspectTabTargetField(tabId: number): Promise<TargetFieldSummary | null> {
  try {
    return (await runInTab(tabId, null))[0] ?? null;
  } catch {
    return null;
  }
}

async function runInTab(tabId: number, request: FieldRequest | null): Promise<FieldMatch[]> {
  const results = await chrome.scripting.executeScript({
    target: { tabId },
    func: injectedFillFields,
    args: [request],
  });
  return results[0]?.result ?? [];
}

/** Fill one key, or every member of a credential group that has a visible field on the page. */
async function fillKeysInTab(
  tabId: number,
  expectedHostname: string,
  keys: VaultKeyIdentity[],
): Promise<FillKeysResult> {
  const [settings, token, tab] = await Promise.all([loadSettings(), loadSessionToken(), resolveTargetTab(tabId)]);
  if (!tab) {
    return { ok: false, code: "no_active_tab", message: "Active tab is no longer available." };
  }

  // Re-verify the live tab URL right before revealing/filling to eliminate navigation race conditions.
  const location = parseTabLocation(tab.url);
  if (!location || location.hostname !== expectedHostname.trim().toLowerCase()) {
    return {
      ok: false,
      code: "domain_not_allowed",
      message: "Tab navigated away from the verified domain.",
    };
  }

  const matchedRule = matchAllowedDomain(location.hostname, settings.allowedDomains);
  if (!matchedRule) {
    return {
      ok: false,
      code: "domain_not_allowed",
      message: `${location.hostname} is not in your allowed domains.`,
    };
  }

  const group = keys.length > 1;
  const origin = location.origin;
  try {
    // Match first, so only keys that have a field on this page are ever decrypted.
    const matches = await runInTab(tab.id, { origin, group, keys: keys.map(({ name }) => ({ name })) });
    const matchedNames = new Set(matches.map((match) => match.keyName));
    const matchedKeys = keys.filter((key) => matchedNames.has(key.name));

    const reveals = await Promise.all(
      matchedKeys.map((key) => revealVaultSecret({ vaultOrigin: settings.vaultOrigin, bearerToken: token }, key)),
    );
    const values: { name: string; value: string }[] = [];
    for (const [index, reveal] of reveals.entries()) {
      if (!reveal.ok) {
        return { ok: false, code: reveal.code, message: reveal.message };
      }
      values.push({ name: matchedKeys[index].name, value: reveal.secret.value });
    }

    const written = values.length > 0 ? await runInTab(tab.id, { origin, group, keys: values }) : [];
    if (written.length === 0) {
      return {
        ok: false,
        code: "no_target_input",
        message: `No field for ${keys.map((key) => key.name).join(", ")} on this page.`,
      };
    }
    return { ok: true, filled: written.map((match) => ({ name: match.keyName, fieldLabel: match.label })) };
  } catch (error) {
    const message = error instanceof Error ? error.message : "Unable to access page input.";
    return {
      ok: false,
      code: "permission_denied",
      message,
    };
  }
}

async function copyKeyOnDemand(key: {
  scope: "personal" | "work";
  folder: string;
  name: string;
}): Promise<CopyKeyResult> {
  const [settings, token] = await Promise.all([loadSettings(), loadSessionToken()]);
  const reveal = await revealVaultSecret({ vaultOrigin: settings.vaultOrigin, bearerToken: token }, key);
  if (!reveal.ok) {
    return {
      ok: false,
      code: reveal.code,
      message: reveal.message,
    };
  }
  return {
    ok: true,
    value: reveal.secret.value,
    clearAfterSeconds: settings.clipboardClearSeconds,
  };
}
