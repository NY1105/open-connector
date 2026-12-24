import type { AutofillResult, BackgroundRequest } from "./types.ts";

import { injectedFillFields } from "./dom-filler.ts";

const WATCH_MS = 5_000;
/** Wait for a burst of DOM changes to settle before looking again. */
const SETTLE_MS = 50;
const MAX_ATTEMPTS = 3;

/**
 * Content script for `*.nicholasyan.site`. It only notices that an empty sign-in field is on the page and says so.
 * The service worker decides, and writes the value itself, so no secret ever passes through here.
 */
export function startAutofill(): void {
  // Chrome may load a page before the user opens it. Nothing is filled until it is shown.
  if ((document as Document & { prerendering?: boolean }).prerendering) {
    document.addEventListener("prerenderingchange", startAutofill, { once: true });
    return;
  }

  let clearedByUser: Element | null = null;
  document.addEventListener(
    "input",
    (event) => {
      const field = event.composedPath()[0] as HTMLInputElement;
      if (event.isTrusted && field.value === "") clearedByUser = field;
    },
    true,
  );
  const mayFill = (): boolean => !clearedByUser?.isConnected && hasEmptySecretField();

  let route = location.pathname;
  let stop = watchForSignIn(mayFill);
  const { navigation } = window as Window & { navigation?: EventTarget };
  navigation?.addEventListener("currententrychange", () => {
    if (location.pathname === route) return;
    route = location.pathname;
    stop();
    stop = watchForSignIn(mayFill);
  });
}

/** `TOKEN` is accepted by every password and token field, so this finds a field for any secret. */
function hasEmptySecretField(): boolean {
  const request = { origin: location.origin, group: false, auto: true, keys: [{ name: "TOKEN" }] };
  return injectedFillFields(request).length > 0;
}

/** Ask for one fill as soon as a field shows up, then stop. Gives up after `WATCH_MS`. */
function watchForSignIn(mayFill: () => boolean): () => void {
  let attempts = 0;
  let asking = false;
  let settleTimer: ReturnType<typeof setTimeout> | undefined;

  const stop = (): void => {
    observer.disconnect();
    clearTimeout(settleTimer);
    clearTimeout(deadline);
  };
  const check = async (): Promise<void> => {
    settleTimer = undefined;
    if (asking || !mayFill()) return;
    asking = true;
    attempts += 1;
    const result = await chrome.runtime
      .sendMessage<AutofillResult>({ type: "AUTOFILL_PAGE" } satisfies BackgroundRequest)
      .catch(() => null);
    asking = false;
    if (!result?.retry || attempts >= MAX_ATTEMPTS) stop();
  };
  const observer = new MutationObserver(() => {
    settleTimer ??= setTimeout(() => void check(), SETTLE_MS);
  });
  const deadline = setTimeout(stop, WATCH_MS);

  observer.observe(document, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["class", "style", "hidden", "disabled", "readonly", "type"],
  });
  void check();
  return stop;
}
