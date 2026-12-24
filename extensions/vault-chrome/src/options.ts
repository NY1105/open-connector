import type { BackgroundRequest, ExtensionSettings, SettingsResponse } from "./types.ts";
import type { VaultListResult } from "./vault-client.ts";

import { DEFAULT_ALLOWED_DOMAINS, normalizeDomainPattern, normalizeVaultOrigin } from "./domains.ts";

const connectionPill = document.getElementById("connection-pill") as HTMLSpanElement;
const banner = document.getElementById("banner") as HTMLDivElement;
const domainForm = document.getElementById("add-domain-form") as HTMLFormElement;
const domainInput = document.getElementById("domain-input") as HTMLInputElement;
const domainList = document.getElementById("domain-list") as HTMLUListElement;
const resetDomainsBtn = document.getElementById("reset-domains-btn") as HTMLButtonElement;
const vaultOriginForm = document.getElementById("vault-origin-form") as HTMLFormElement;
const vaultOriginInput = document.getElementById("vault-origin-input") as HTMLInputElement;
const testConnectionBtn = document.getElementById("test-connection-btn") as HTMLButtonElement;
const sessionTokenForm = document.getElementById("session-token-form") as HTMLFormElement;
const sessionTokenInput = document.getElementById("session-token-input") as HTMLInputElement;
const clearTokenBtn = document.getElementById("clear-token-btn") as HTMLButtonElement;
const authModeBadge = document.getElementById("auth-mode-badge") as HTMLSpanElement;
const clipboardClearSelect = document.getElementById("clipboard-clear-select") as HTMLSelectElement;
const autofillToggle = document.getElementById("autofill-toggle") as HTMLInputElement;
const pinnedCard = document.getElementById("pinned-card") as HTMLElement;
const pinnedList = document.getElementById("pinned-list") as HTMLUListElement;

let currentSettings: ExtensionSettings | null = null;

async function sendBackground<T>(request: BackgroundRequest): Promise<T> {
  return chrome.runtime.sendMessage<T>(request);
}

function showBanner(kind: "ok" | "error", text: string): void {
  banner.className = `banner ${kind}`;
  banner.textContent = text;
  banner.hidden = false;
}

function renderSettings(response: SettingsResponse): void {
  currentSettings = response.settings;
  vaultOriginInput.value = response.settings.vaultOrigin;
  clipboardClearSelect.value = String(response.settings.clipboardClearSeconds);
  autofillToggle.checked = response.settings.autofillOnLoad;

  authModeBadge.textContent = !response.hasSessionToken
    ? "Session cookie"
    : response.sessionTokenMode === "runtime_bearer"
      ? "Scoped token (RAM)"
      : "Admin bearer (RAM)";

  domainList.innerHTML = "";
  for (const pattern of response.settings.allowedDomains) {
    const li = document.createElement("li");
    li.className = "domain-chip";

    const label = document.createElement("span");
    label.textContent = pattern;

    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "chip-remove";
    removeBtn.textContent = "×";
    removeBtn.setAttribute("aria-label", `Remove ${pattern}`);
    removeBtn.addEventListener("click", async () => {
      if (!currentSettings) return;
      const next = currentSettings.allowedDomains.filter((item) => item !== pattern);
      const saved = await sendBackground<SettingsResponse>({
        type: "SAVE_SETTINGS",
        settings: { allowedDomains: next },
      });
      renderSettings(saved);
      showBanner("ok", `Removed ${pattern}`);
    });

    li.append(label, removeBtn);
    domainList.appendChild(li);
  }

  const pinnedEntries = Object.entries(response.settings.pinnedByHost);
  pinnedCard.hidden = pinnedEntries.length === 0;
  pinnedList.innerHTML = "";
  for (const [host, keyId] of pinnedEntries) {
    const [, folder, name] = keyId.split("\0");
    const li = document.createElement("li");
    li.className = "pinned-row";

    const info = document.createElement("span");
    const hostEl = document.createElement("span");
    hostEl.className = "pinned-host";
    hostEl.textContent = `${host} → `;
    const keyEl = document.createElement("span");
    keyEl.textContent = folder ? `${folder}/${name}` : name;
    info.append(hostEl, keyEl);

    const unpinBtn = document.createElement("button");
    unpinBtn.type = "button";
    unpinBtn.className = "btn";
    unpinBtn.textContent = "Unpin";
    unpinBtn.addEventListener("click", async () => {
      if (!currentSettings) return;
      const nextPinned = { ...currentSettings.pinnedByHost };
      delete nextPinned[host];
      const saved = await sendBackground<SettingsResponse>({
        type: "SAVE_SETTINGS",
        settings: { pinnedByHost: nextPinned },
      });
      renderSettings(saved);
    });

    li.append(info, unpinBtn);
    pinnedList.appendChild(li);
  }
}

async function checkConnection(): Promise<void> {
  connectionPill.className = "status-pill";
  connectionPill.textContent = "Checking…";
  const result = await sendBackground<VaultListResult>({ type: "CHECK_CONNECTION" });
  if (result.ok) {
    connectionPill.className = "status-pill ok";
    connectionPill.textContent = `Connected (${result.keys.length} keys)`;
  } else if (result.code === "auth_required") {
    connectionPill.className = "status-pill warn";
    connectionPill.textContent = "Sign in required";
  } else if (result.code === "biometric_required") {
    connectionPill.className = "status-pill warn";
    connectionPill.textContent = "Touch ID locked";
  } else {
    connectionPill.className = "status-pill error";
    connectionPill.textContent = "Unreachable";
  }
}

domainForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const normalized = normalizeDomainPattern(domainInput.value);
  if (!normalized) {
    showBanner("error", "Invalid domain pattern. Use an exact host or *.example.com.");
    return;
  }
  const saved = await sendBackground<SettingsResponse>({
    type: "SAVE_SETTINGS",
    settings: {
      allowedDomains: [...(currentSettings?.allowedDomains ?? []), normalized],
    },
  });
  domainInput.value = "";
  renderSettings(saved);
  showBanner("ok", `Added ${normalized}`);
});

resetDomainsBtn.addEventListener("click", async () => {
  const saved = await sendBackground<SettingsResponse>({
    type: "SAVE_SETTINGS",
    settings: { allowedDomains: [...DEFAULT_ALLOWED_DOMAINS] },
  });
  renderSettings(saved);
  showBanner("ok", "Restored default domains");
});

vaultOriginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const origin = normalizeVaultOrigin(vaultOriginInput.value);
  if (!origin) {
    showBanner("error", "Enter a valid https:// origin (or http://localhost).");
    return;
  }
  try {
    await chrome.permissions.request({ origins: [`${origin}/*`] });
  } catch {
    // Optional origin grant may be declined or already included in host_permissions.
  }
  const saved = await sendBackground<SettingsResponse>({
    type: "SAVE_SETTINGS",
    settings: { vaultOrigin: origin },
  });
  renderSettings(saved);
  showBanner("ok", `Vault origin set to ${origin}`);
  await checkConnection();
});

sessionTokenForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const token = sessionTokenInput.value.trim();
  if (!token) return;
  const saved = await sendBackground<SettingsResponse>({
    type: "SET_SESSION_TOKEN",
    token,
  });
  sessionTokenInput.value = "";
  renderSettings(saved);
  showBanner("ok", "Session token stored in RAM (cleared on browser close)");
  await checkConnection();
});

clearTokenBtn.addEventListener("click", async () => {
  const saved = await sendBackground<SettingsResponse>({ type: "CLEAR_SESSION_TOKEN" });
  sessionTokenInput.value = "";
  renderSettings(saved);
  showBanner("ok", "Cleared session token");
  await checkConnection();
});

clipboardClearSelect.addEventListener("change", async () => {
  const seconds = Number(clipboardClearSelect.value);
  const saved = await sendBackground<SettingsResponse>({
    type: "SAVE_SETTINGS",
    settings: { clipboardClearSeconds: Number.isFinite(seconds) ? seconds : 30 },
  });
  renderSettings(saved);
});

autofillToggle.addEventListener("change", async () => {
  const saved = await sendBackground<SettingsResponse>({
    type: "SAVE_SETTINGS",
    settings: { autofillOnLoad: autofillToggle.checked },
  });
  renderSettings(saved);
});

testConnectionBtn.addEventListener("click", () => void checkConnection());

async function init(): Promise<void> {
  const response = await sendBackground<SettingsResponse>({ type: "GET_SETTINGS" });
  renderSettings(response);
  await checkConnection();
}

void init();
