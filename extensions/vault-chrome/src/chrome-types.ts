/** Minimal typed subset of Chrome MV3 Extension APIs used by Open Connector Vault. */

export interface ChromeTab {
  id?: number;
  url?: string;
  title?: string;
  active?: boolean;
}

export interface ChromeStorageArea {
  get(keys?: string | string[] | Record<string, unknown> | null): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
  clear(): Promise<void>;
}

export interface ChromeInjectionResult<T = unknown> {
  frameId: number;
  result?: T;
}

export interface ChromeScriptingExecuteOptions<Args extends unknown[], Result> {
  target: { tabId: number; documentIds?: string[] };
  func: (...args: Args) => Result;
  args?: Args;
}

export interface ChromeMessageSender {
  id?: string;
  url?: string;
  /** Real security origin: `null` as a string for a sandboxed document, whatever its URL is. */
  origin?: string;
  tab?: ChromeTab;
  frameId?: number;
  documentId?: string;
  documentLifecycle?: "prerender" | "active" | "cached" | "pending_deletion";
}

export interface ChromeRuntimeApi {
  id: string;
  lastError?: { message?: string };
  sendMessage<Response = unknown>(message: unknown): Promise<Response>;
  onMessage: {
    addListener(
      callback: (
        message: unknown,
        sender: ChromeMessageSender,
        sendResponse: (response?: unknown) => void,
      ) => boolean | void,
    ): void;
  };
  openOptionsPage(): Promise<void>;
  getURL(path: string): string;
}

export interface ChromeTabsApi {
  query(queryInfo: { active?: boolean; currentWindow?: boolean; lastFocusedWindow?: boolean }): Promise<ChromeTab[]>;
  get(tabId: number): Promise<ChromeTab>;
  create(createProperties: { url: string; active?: boolean }): Promise<ChromeTab>;
}

export interface ChromeScriptingApi {
  executeScript<Args extends unknown[], Result>(
    injection: ChromeScriptingExecuteOptions<Args, Result>,
  ): Promise<Array<ChromeInjectionResult<Result>>>;
}

export interface ChromePermissionsApi {
  contains(permissions: { origins?: string[]; permissions?: string[] }): Promise<boolean>;
  request(permissions: { origins?: string[]; permissions?: string[] }): Promise<boolean>;
}

export interface ChromeApi {
  runtime: ChromeRuntimeApi;
  tabs: ChromeTabsApi;
  scripting: ChromeScriptingApi;
  storage: {
    sync: ChromeStorageArea;
    local: ChromeStorageArea;
    session?: ChromeStorageArea;
  };
  permissions: ChromePermissionsApi;
}

declare global {
  const chrome: ChromeApi;
}
