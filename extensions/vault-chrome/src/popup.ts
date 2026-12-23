import type { CredentialGroup } from "./groups.ts";
import type { RankedVaultKey } from "./ranking.ts";
import type { BackgroundRequest, CopyKeyResult, FillKeysResult, PopupState, VaultKeyMetadata } from "./types.ts";

import { buildCredentialGroups, indexGroupsByKeyId } from "./groups.ts";
import { rankVaultKeys } from "./ranking.ts";
import { toVaultKeyId } from "./types.ts";

const domainBadge = document.getElementById("domain-badge") as HTMLSpanElement;
const statusToast = document.getElementById("status-toast") as HTMLDivElement;
const popupBody = document.getElementById("popup-body") as HTMLElement;
const refreshBtn = document.getElementById("refresh-btn") as HTMLButtonElement;
const optionsBtn = document.getElementById("options-btn") as HTMLButtonElement;

let state: PopupState | null = null;
let searchQuery = "";
/** Key or credential group being filled or copied. */
let busyKeyId: string | null = null;
let copiedKeyId: string | null = null;
let clipboardClearTimer: number | null = null;
let copiedFeedbackTimer: number | null = null;

function readExplicitTabId(): number | undefined {
  const params = new URLSearchParams(window.location.search);
  const raw = params.get("tabId");
  if (!raw) return undefined;
  const parsed = Number(raw);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : undefined;
}

async function sendBackground<T>(request: BackgroundRequest): Promise<T> {
  return chrome.runtime.sendMessage<T>(request);
}

function showToast(kind: "ok" | "warn" | "error", text: string): void {
  statusToast.className = `status-toast ${kind}`;
  statusToast.textContent = text;
  statusToast.hidden = false;
}

function clearToast(): void {
  statusToast.hidden = true;
  statusToast.textContent = "";
}

async function loadState(): Promise<void> {
  clearToast();
  popupBody.innerHTML = `<div class="loading-state"><span class="spinner" aria-hidden="true"></span><span>Loading…</span></div>`;

  try {
    state = await sendBackground<PopupState>({
      type: "GET_POPUP_STATE",
      tabId: readExplicitTabId(),
    });
    render();
  } catch (error) {
    const message = error instanceof Error ? error.message : "Unable to load Vault state.";
    renderErrorCard("Connection error", message);
  }
}

function render(): void {
  if (!state) return;

  if (state.hostname) {
    domainBadge.textContent = state.hostname;
    domainBadge.className = `domain-badge ${state.allowed ? "allowed" : "blocked"}`;
    domainBadge.hidden = false;
  } else {
    domainBadge.hidden = true;
  }

  if (!state.hostname) {
    renderNonWebState(state.vaultOrigin);
    return;
  }

  if (!state.allowed) {
    renderBlockedDomainState(state.hostname);
    return;
  }

  if (state.authState.status === "auth_required") {
    renderAuthRequiredState(state.vaultOrigin);
    return;
  }

  if (state.authState.status === "biometric_required") {
    renderBiometricRequiredState(state.vaultOrigin);
    return;
  }

  if (state.authState.status === "error") {
    renderErrorCard("Vault unreachable", state.authState.message);
    return;
  }

  renderKeysView(state);
}

function renderNonWebState(vaultOrigin: string): void {
  popupBody.innerHTML = "";
  const card = createStateCard({
    iconKind: "neutral",
    iconSvg: shieldIconSvg(),
    title: "No web page",
    subtitle: vaultOrigin.replace(/^https?:\/\//, ""),
    primaryLabel: "Open Vault",
    onPrimary: () => openVaultTab(vaultOrigin),
    secondaryLabel: "Settings",
    onSecondary: () => void chrome.runtime.openOptionsPage(),
  });
  popupBody.appendChild(card);
}

function renderBlockedDomainState(hostname: string): void {
  popupBody.innerHTML = "";
  const card = createStateCard({
    iconKind: "warn",
    iconSvg: shieldOffIconSvg(),
    title: "Domain not allowed",
    subtitle: hostname,
    primaryLabel: `Add ${hostname}`,
    onPrimary: async () => {
      // Save first: the permission prompt can take focus and close this popup before it resolves.
      const saved = sendBackground({ type: "ADD_ALLOWED_DOMAIN", pattern: hostname });
      const originPattern = `https://${hostname}/*`;
      try {
        await chrome.permissions.request({ origins: [originPattern] });
      } catch {
        // Optional host permission grant is best-effort; activeTab still permits explicit fill.
      }
      await saved;
      await loadState();
    },
    secondaryLabel: "Settings",
    onSecondary: () => void chrome.runtime.openOptionsPage(),
  });
  popupBody.appendChild(card);
}

function renderAuthRequiredState(vaultOrigin: string): void {
  popupBody.innerHTML = "";
  const card = createStateCard({
    iconKind: "warn",
    iconSvg: lockIconSvg(),
    title: "Sign in required",
    subtitle: vaultOrigin.replace(/^https?:\/\//, ""),
    primaryLabel: "Open Vault",
    onPrimary: () => openVaultTab(vaultOrigin),
    secondaryLabel: "Retry",
    onSecondary: () => void loadState(),
  });
  popupBody.appendChild(card);
}

function renderBiometricRequiredState(vaultOrigin: string): void {
  popupBody.innerHTML = "";
  const card = createStateCard({
    iconKind: "warn",
    iconSvg: fingerprintIconSvg(),
    title: "Touch ID unlock required",
    subtitle: vaultOrigin.replace(/^https?:\/\//, ""),
    primaryLabel: "Unlock Vault",
    onPrimary: () => openVaultTab(vaultOrigin),
    secondaryLabel: "Retry",
    onSecondary: () => void loadState(),
  });
  popupBody.appendChild(card);
}

function renderErrorCard(title: string, detail: string): void {
  popupBody.innerHTML = "";
  const card = createStateCard({
    iconKind: "danger",
    iconSvg: alertIconSvg(),
    title,
    subtitle: detail,
    primaryLabel: "Retry",
    onPrimary: () => void loadState(),
    secondaryLabel: "Settings",
    onSecondary: () => void chrome.runtime.openOptionsPage(),
  });
  popupBody.appendChild(card);
}

function renderKeysView(currentState: PopupState): void {
  popupBody.innerHTML = "";

  const toolbar = document.createElement("div");
  toolbar.className = "toolbar";

  const searchWrap = document.createElement("div");
  searchWrap.className = "search-wrap";
  searchWrap.innerHTML = `<svg class="search-icon" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>`;

  const searchInput = document.createElement("input");
  searchInput.type = "search";
  searchInput.className = "search-input";
  searchInput.placeholder = "Search keys";
  searchInput.value = searchQuery;
  searchInput.setAttribute("aria-label", "Search keys");
  searchInput.addEventListener("input", () => {
    searchQuery = searchInput.value;
    renderKeyList(listContainer, currentState);
  });
  searchWrap.appendChild(searchInput);

  const fieldChip = document.createElement("span");
  const hasTarget = Boolean(currentState.targetField?.found);
  fieldChip.className = `field-chip${hasTarget ? " ready" : ""}`;
  const fieldLabel = hasTarget ? currentState.targetField?.label || "Input" : "No input";
  fieldChip.title = fieldLabel;
  fieldChip.innerHTML = `<span class="field-chip-dot" aria-hidden="true"></span>`;
  fieldChip.appendChild(document.createTextNode(fieldLabel));

  toolbar.appendChild(searchWrap);
  toolbar.appendChild(fieldChip);

  const listContainer = document.createElement("div");
  listContainer.className = "key-list-scroll";
  listContainer.id = "key-list";

  popupBody.appendChild(toolbar);
  popupBody.appendChild(listContainer);

  renderKeyList(listContainer, currentState);
  searchInput.focus();
}

function renderKeyList(container: HTMLElement, currentState: PopupState): void {
  container.innerHTML = "";
  const ranked = rankVaultKeys(currentState.keys, {
    hostname: currentState.hostname,
    pinnedKeyId: currentState.pinnedKeyId,
    query: searchQuery,
  });

  if (ranked.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = searchQuery.trim() ? "No matching keys" : "No keys in Vault";
    container.appendChild(empty);
    return;
  }

  const groupsByKeyId = indexGroupsByKeyId(buildCredentialGroups(currentState.keys));
  const shown = new Set<CredentialGroup>();
  /** One element per lone key, and one per group at the place of its best-ranked member. */
  const createRows = (entries: RankedVaultKey[]): HTMLElement[] =>
    entries.flatMap((entry) => {
      const group = groupsByKeyId.get(entry.keyId);
      if (!group) return [createKeyRow(entry.item, entry.pinned, currentState)];
      if (shown.has(group)) return [];
      shown.add(group);
      return [createGroupCard(group, currentState)];
    });

  if (searchQuery.trim().length > 0) {
    container.append(...createRows(ranked));
    return;
  }

  const matched = createRows(ranked.filter((entry) => entry.matched));
  const others = createRows(ranked.filter((entry) => !entry.matched));
  if (matched.length > 0) {
    container.append(createSectionHeading("Matched", matched.length), ...matched);
  }
  if (others.length > 0) {
    container.append(createSectionHeading(matched.length > 0 ? "All keys" : "Vault keys", others.length), ...others);
  }
}

function createGroupCard(group: CredentialGroup, currentState: PopupState): HTMLElement {
  const card = document.createElement("div");
  card.className = "group-card";
  card.dataset.groupName = group.name;
  card.setAttribute("role", "group");
  card.setAttribute("aria-label", group.name);

  const head = document.createElement("div");
  head.className = "group-head";
  const info = document.createElement("div");
  info.className = "key-info";
  const nameEl = document.createElement("div");
  nameEl.className = "key-name";
  nameEl.textContent = group.name;
  nameEl.title = group.folder ? `${group.folder}/${group.name}` : group.name;
  const rolesEl = document.createElement("div");
  rolesEl.className = "group-roles";
  rolesEl.textContent = group.roles.join(" + ");
  info.append(nameEl, rolesEl);

  const fillBtn = document.createElement("button");
  fillBtn.type = "button";
  fillBtn.className = "btn btn-primary btn-fill-group";
  fillBtn.textContent = busyKeyId === group.id ? "…" : "Fill group";
  fillBtn.disabled = busyKeyId !== null || currentState.tabId === null;
  fillBtn.addEventListener("click", () => void handleFill(group.id, group.members));
  head.append(info, fillBtn);

  const rows = group.members.map((item) =>
    createKeyRow(item, currentState.pinnedKeyId === toVaultKeyId(item), currentState),
  );
  card.append(head, ...rows);
  return card;
}

function createSectionHeading(label: string, count: number): HTMLElement {
  const heading = document.createElement("div");
  heading.className = "section-heading";
  const left = document.createElement("span");
  left.textContent = label;
  const right = document.createElement("span");
  right.textContent = String(count);
  heading.append(left, right);
  return heading;
}

function createKeyRow(item: VaultKeyMetadata, pinned: boolean, currentState: PopupState): HTMLElement {
  const keyId = toVaultKeyId(item);
  const row = document.createElement("div");
  row.className = `key-row${pinned ? " pinned" : ""}`;
  row.dataset.keyName = item.name;
  row.dataset.folder = item.folder;

  const left = document.createElement("div");
  left.className = "key-left";

  const pinBtn = document.createElement("button");
  pinBtn.type = "button";
  pinBtn.className = `pin-btn${pinned ? " active" : ""}`;
  pinBtn.title = pinned ? "Unpin" : "Pin for domain";
  pinBtn.setAttribute("aria-label", pinned ? `Unpin ${item.name}` : `Pin ${item.name}`);
  pinBtn.innerHTML = pinIconSvg(pinned);
  pinBtn.addEventListener("click", async () => {
    if (!currentState.hostname) return;
    const response = await sendBackground<{ ok: boolean; pinnedKeyId: string | null }>({
      type: "TOGGLE_PIN_KEY",
      hostname: currentState.hostname,
      keyId,
    });
    if (state) {
      state.pinnedKeyId = response.pinnedKeyId;
      const listEl = document.getElementById("key-list");
      if (listEl) renderKeyList(listEl, state);
    }
  });

  const info = document.createElement("div");
  info.className = "key-info";

  const nameEl = document.createElement("div");
  nameEl.className = "key-name";
  nameEl.textContent = item.name;
  nameEl.title = item.name;

  const meta = document.createElement("div");
  meta.className = "key-meta";

  if (item.folder) {
    const folderTag = document.createElement("span");
    folderTag.className = "folder-tag";
    folderTag.textContent = item.folder;
    folderTag.title = item.folder;
    meta.appendChild(folderTag);
  }

  const scopeTag = document.createElement("span");
  scopeTag.className = "scope-tag";
  scopeTag.textContent = item.scope;
  meta.appendChild(scopeTag);

  const hintTag = document.createElement("span");
  hintTag.className = "hint-tag";
  hintTag.textContent = item.hint;
  meta.appendChild(hintTag);

  info.append(nameEl, meta);
  left.append(pinBtn, info);

  const actions = document.createElement("div");
  actions.className = "key-actions";

  const fillBtn = document.createElement("button");
  fillBtn.type = "button";
  fillBtn.className = "btn btn-primary btn-fill";
  fillBtn.textContent = busyKeyId === keyId ? "…" : "Fill";
  fillBtn.disabled = busyKeyId !== null || currentState.tabId === null;
  fillBtn.addEventListener("click", () => void handleFill(keyId, [item]));

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = `btn btn-copy${copiedKeyId === keyId ? " copied" : ""}`;
  copyBtn.textContent = copiedKeyId === keyId ? "Copied" : "Copy";
  copyBtn.disabled = busyKeyId !== null;
  copyBtn.addEventListener("click", () => void handleCopy(item));

  actions.append(fillBtn, copyBtn);
  row.append(left, actions);
  return row;
}

async function handleFill(busyId: string, items: VaultKeyMetadata[]): Promise<void> {
  if (!state || state.tabId === null || !state.hostname) return;
  busyKeyId = busyId;
  clearToast();
  renderKeyListIfMounted();

  try {
    const result = await sendBackground<FillKeysResult>({
      type: "FILL_KEYS",
      tabId: state.tabId,
      hostname: state.hostname,
      keys: items.map(({ scope, folder, name }) => ({ scope, folder, name })),
    });

    if (result.ok) {
      const filled = result.filled ?? [];
      const names = filled.map(({ name }) => name).join(", ");
      const detail = items.length > 1 ? ` · ${filled.length} of ${items.length}` : ` → ${filled[0]?.fieldLabel}`;
      showToast("ok", `Filled ${names}${detail}`);
      return;
    }

    if (result.code === "auth_required") {
      state.authState = { status: "auth_required", message: result.message ?? "Sign in required." };
      render();
      return;
    }

    if (result.code === "biometric_required") {
      state.authState = { status: "biometric_required", message: result.message ?? "Touch ID required." };
      render();
      return;
    }

    showToast("warn", result.message || "Unable to fill field.");
  } catch (error) {
    showToast("error", error instanceof Error ? error.message : "Fill failed.");
  } finally {
    busyKeyId = null;
    renderKeyListIfMounted();
  }
}

async function handleCopy(item: VaultKeyMetadata): Promise<void> {
  if (!state) return;
  const keyId = toVaultKeyId(item);
  busyKeyId = keyId;
  clearToast();
  renderKeyListIfMounted();

  try {
    const result = await sendBackground<CopyKeyResult>({
      type: "COPY_KEY",
      key: { scope: item.scope, folder: item.folder, name: item.name },
    });

    if (!result.ok || typeof result.value !== "string") {
      if (result.code === "auth_required") {
        state.authState = { status: "auth_required", message: result.message ?? "Sign in required." };
        render();
        return;
      }
      if (result.code === "biometric_required") {
        state.authState = { status: "biometric_required", message: result.message ?? "Touch ID required." };
        render();
        return;
      }
      showToast("error", result.message || "Unable to copy secret.");
      return;
    }

    await navigator.clipboard.writeText(result.value);
    result.value = undefined;

    copiedKeyId = keyId;
    if (copiedFeedbackTimer !== null) window.clearTimeout(copiedFeedbackTimer);
    copiedFeedbackTimer = window.setTimeout(() => {
      copiedKeyId = null;
      renderKeyListIfMounted();
    }, 2000);

    const clearSec = result.clearAfterSeconds ?? state.clipboardClearSeconds;
    if (clearSec > 0) {
      if (clipboardClearTimer !== null) window.clearTimeout(clipboardClearTimer);
      clipboardClearTimer = window.setTimeout(() => {
        void navigator.clipboard.writeText("").catch(() => undefined);
      }, clearSec * 1000);
      showToast("ok", `Copied ${item.name} · clears in ${clearSec}s`);
    } else {
      showToast("ok", `Copied ${item.name}`);
    }
  } catch (error) {
    showToast("error", error instanceof Error ? error.message : "Copy failed.");
  } finally {
    busyKeyId = null;
    renderKeyListIfMounted();
  }
}

function renderKeyListIfMounted(): void {
  if (!state) return;
  const listEl = document.getElementById("key-list");
  if (listEl) {
    renderKeyList(listEl, state);
  }
}

function openVaultTab(vaultOrigin: string): void {
  void chrome.tabs.create({ url: `${vaultOrigin}/vault`, active: true });
}

function createStateCard(config: {
  iconKind: "neutral" | "warn" | "danger";
  iconSvg: string;
  title: string;
  subtitle: string;
  primaryLabel: string;
  onPrimary: () => void | Promise<void>;
  secondaryLabel?: string;
  onSecondary?: () => void | Promise<void>;
}): HTMLElement {
  const card = document.createElement("div");
  card.className = "state-card";

  const head = document.createElement("div");
  head.className = "state-head";

  const icon = document.createElement("div");
  icon.className = `state-icon${config.iconKind === "neutral" ? "" : ` ${config.iconKind}`}`;
  icon.innerHTML = config.iconSvg;

  const titles = document.createElement("div");
  titles.className = "state-titles";

  const h1 = document.createElement("h1");
  h1.className = "state-title";
  h1.textContent = config.title;

  const sub = document.createElement("div");
  sub.className = "state-host";
  sub.textContent = config.subtitle;
  sub.title = config.subtitle;

  titles.append(h1, sub);
  head.append(icon, titles);

  const actions = document.createElement("div");
  actions.className = "state-actions";

  const primary = document.createElement("button");
  primary.type = "button";
  primary.className = "btn btn-primary";
  primary.textContent = config.primaryLabel;
  primary.addEventListener("click", () => void config.onPrimary());
  actions.appendChild(primary);

  if (config.secondaryLabel && config.onSecondary) {
    const secondary = document.createElement("button");
    secondary.type = "button";
    secondary.className = "btn";
    secondary.textContent = config.secondaryLabel;
    secondary.addEventListener("click", () => void config.onSecondary?.());
    actions.appendChild(secondary);
  }

  card.append(head, actions);
  return card;
}

function shieldIconSvg(): string {
  return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`;
}

function shieldOffIconSvg(): string {
  return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19.69 14a6.9 6.9 0 0 0 .31-2V5l-8-3-3.16 1.18"/><path d="M4.73 4.73 4 5v7c0 6 8 10 8 10a20.29 20.29 0 0 0 5.62-4.38"/><line x1="2" y1="2" x2="22" y2="22"/></svg>`;
}

function lockIconSvg(): string {
  return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`;
}

function fingerprintIconSvg(): string {
  return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .131-5.354 0-6"/><path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"/><path d="M8.65 22c.21-.66.45-1.32.57-2"/><path d="M9 6.8a6 6 0 0 1 9 5.2v2"/></svg>`;
}

function alertIconSvg(): string {
  return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`;
}

function pinIconSvg(filled: boolean): string {
  return filled
    ? `<svg viewBox="0 0 24 24" width="13" height="13" fill="currentColor" stroke="currentColor" stroke-width="2"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>`
    : `<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>`;
}

refreshBtn.addEventListener("click", () => void loadState());
optionsBtn.addEventListener("click", () => void chrome.runtime.openOptionsPage());

void loadState();
