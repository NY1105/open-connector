export type VaultScope = "personal" | "work";

export type VaultProviderKind = "cloudflare_vault" | "infisical" | "doppler";

/** Non-secret key metadata returned by Open Connector Vault list endpoints. */
export interface VaultKeyMetadata {
  name: string;
  scope: VaultScope;
  folder: string;
  provider: VaultProviderKind;
  updated_at: string;
  hint: string;
  description?: string;
  /** Issuing service, such as `stripe`. */
  key_provider?: string;
  /** Page where the key is rotated. Its host is the item's stored domain. */
  rotation_url?: string;
}

/** Stable identifier for a single `(scope, folder, name)` key entry. */
export interface VaultKeyIdentity {
  scope: VaultScope;
  folder: string;
  name: string;
}

/** Decrypted secret payload fetched strictly on-demand in memory. Never persisted. */
export interface VaultSecretValue {
  name: string;
  scope: VaultScope;
  folder?: string;
  value: string;
  provider: VaultProviderKind;
  updated_at: string;
  hint: string;
}

export interface TargetFieldSummary {
  found: boolean;
  label: string;
  inputType: string;
  isFocused: boolean;
}

/** Non-secret extension configuration persisted in `chrome.storage.sync`. */
export interface ExtensionSettings {
  vaultOrigin: string;
  allowedDomains: string[];
  clipboardClearSeconds: number;
  pinnedByHost: Record<string, string>;
  /** Set once the built-in domains were merged in, so removing one in Settings sticks. */
  knownDomainsSeeded: boolean;
  /** Fill sign-in fields on `*.nicholasyan.site` when the page loads. */
  autofillOnLoad: boolean;
}

export type VaultAuthMode = "cookie" | "admin_bearer" | "runtime_bearer";

export type VaultAuthState =
  | { status: "ready"; mode: VaultAuthMode }
  | { status: "auth_required"; message: string }
  | { status: "biometric_required"; message: string }
  | { status: "error"; message: string };

export interface PopupState {
  tabId: number | null;
  tabUrl: string | null;
  hostname: string | null;
  allowed: boolean;
  matchedRule: string | null;
  targetField: TargetFieldSummary | null;
  vaultOrigin: string;
  authState: VaultAuthState;
  keys: VaultKeyMetadata[];
  pinnedKeyId: string | null;
  clipboardClearSeconds: number;
}

export interface FillKeysResult {
  ok: boolean;
  /** Keys that were written, with the label of the field each one went into. */
  filled?: { name: string; fieldLabel: string }[];
  code?:
    | "domain_not_allowed"
    | "no_active_tab"
    | "no_target_input"
    | "auth_required"
    | "biometric_required"
    | "permission_denied"
    | "error";
  message?: string;
}

/** Reply to a content script. It never carries a key name or a value. */
export interface AutofillResult {
  filled: boolean;
  /** The page had no matching field yet, so a later render is worth another look. */
  retry: boolean;
}

export interface CopyKeyResult {
  ok: boolean;
  code?: "auth_required" | "biometric_required" | "error";
  message?: string;
  value?: string;
  clearAfterSeconds?: number;
}

export interface SettingsResponse {
  settings: ExtensionSettings;
  hasSessionToken: boolean;
  sessionTokenMode: VaultAuthMode;
}

export type BackgroundRequest =
  | { type: "AUTOFILL_PAGE" }
  | { type: "GET_POPUP_STATE"; tabId?: number }
  | { type: "FILL_KEYS"; tabId: number; hostname: string; keys: VaultKeyIdentity[] }
  | { type: "COPY_KEY"; key: VaultKeyIdentity }
  | { type: "ADD_ALLOWED_DOMAIN"; pattern: string }
  | { type: "TOGGLE_PIN_KEY"; hostname: string; keyId: string }
  | { type: "GET_SETTINGS" }
  | { type: "SAVE_SETTINGS"; settings: Partial<ExtensionSettings> }
  | { type: "SET_SESSION_TOKEN"; token: string }
  | { type: "CLEAR_SESSION_TOKEN" }
  | { type: "CHECK_CONNECTION" };

export function toVaultKeyId(key: VaultKeyIdentity): string {
  return `${key.scope}\0${key.folder}\0${key.name}`;
}
