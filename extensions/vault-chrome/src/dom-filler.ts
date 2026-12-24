import type { TargetFieldSummary } from "./types.ts";

export interface FieldRequest {
  /** Origin verified by the service worker. A page that navigated elsewhere in the meantime is never touched. */
  origin: string;
  /** Keys filled together as one credential group. Each goes only into a field that clearly asks for it. */
  group: boolean;
  /**
   * Page-load fill without a user action. Uses only empty password, token and identity fields of the top document,
   * skips one-time codes and new passwords, needs a password or token field, and never moves focus.
   */
  auto?: boolean;
  /** Without a `value`, a key is only matched to its field. Nothing is written. */
  keys: { name: string; value?: string }[];
}

export interface FieldMatch extends TargetFieldSummary {
  keyName: string;
}

/**
 * Self-contained page function for `chrome.scripting.executeScript`: match keys to visible fields and write the
 * values that were given. Returns the matched keys only. With `null` it describes the likely target field.
 * Never returns field values. An `auto` request only checks that a field is empty.
 *
 * Searches the top document, open shadow roots and same-origin iframes. A cross-origin iframe exposes no
 * `contentDocument`, so it can never be inspected or filled.
 */
export function injectedFillFields(request: FieldRequest | null, doc: Document = document): FieldMatch[] {
  type Field = HTMLInputElement | HTMLTextAreaElement;
  type FieldKind = "password" | "token" | "identity" | "freeText" | "neutral";
  type KeyKind = "password" | "token" | "identity" | "detail";
  /** `ownWords` is set for token keys only. */
  type KeyRole = { field: RegExp; kind: KeyKind; ownWords?: string };

  const blockedTypes = new Set([
    "hidden",
    "checkbox",
    "radio",
    "submit",
    "button",
    "file",
    "image",
    "reset",
    "range",
    "color",
    "date",
    "datetime-local",
    "month",
    "time",
    "week",
  ]);
  // Every pattern below runs on `wordsOf`: lower-case words split by single spaces, so `passport` is never `pass`.
  const freeTextWords = /\b(search|query|filter|comments?|message|notes?|reply|feedback|chat|bio|description)\b/;
  const nameWords = /user ?name|e ?mail|\bhandle\b/;
  const tokenWords =
    /\b(tokens?|secret|bearer|credentials?|apikey|(api|owner|access|private|secret|service|license|auth|signing) key)\b/;
  /** A token's metadata, such as "Token name" or "Access key ID", is not the token. */
  const tokenDetailWords = /\b(name|id|identifier|title|label|expir\w*)\b/;
  const accountWords = /\b(user|account|login|identifier)\b/;

  /** Key role -> the words a field uses to ask for it. The first match wins, so passwords are never misread. */
  const keyRoles: { key: RegExp; field: RegExp; kind: KeyKind }[] = [
    {
      key: /password|passwd|passcode|passphrase|pwd|(^|[^a-z])(pass|pin)([^a-z]|$)/i,
      field: /\bpass(word|wd|code|phrase)?\b/,
      kind: "password",
    },
    { key: /mail$/i, field: /e ?mail/, kind: "identity" },
    { key: /(user_?name|user_id|user|login)$/i, field: /user ?name|\b(user|login|handle)\b/, kind: "identity" },
    { key: /account(_s?id)?$/i, field: /\baccount\b/, kind: "detail" },
    {
      key: /(org|organization|tenant|workspace|team|company)(_(id|slug|name))?$|subdomain$/i,
      field: /\b(org|organi[sz]ation|tenant|workspace|team|company|subdomain)\b/,
      kind: "detail",
    },
    { key: /region$/i, field: /\bregion\b/, kind: "detail" },
    { key: /project_(id|ref)$/i, field: /\bproject\b/, kind: "detail" },
  ];

  const typeOf = (el: Field): string =>
    el.tagName.toLowerCase() === "textarea" ? "textarea" : (el.type || "text").toLowerCase();

  const isFillable = (el: Element | null): el is Field => {
    if (!el || !["input", "textarea"].includes(el.tagName.toLowerCase())) return false;
    const field = el as Field;
    if (blockedTypes.has(typeOf(field)) || field.disabled || field.readOnly) return false;
    if (field.hidden || field.getAttribute("aria-hidden") === "true") return false;
    const style = field.ownerDocument.defaultView?.getComputedStyle(field);
    if (style && (style.display === "none" || style.visibility === "hidden" || style.opacity === "0")) return false;
    const rect = field.getBoundingClientRect();
    return rect.width > 0 || rect.height > 0;
  };

  /** Nested tree behind an element: its open shadow root, or its document when it is a same-origin iframe. */
  const innerRoot = (el: Element): Document | ShadowRoot | null =>
    el.shadowRoot ?? (el as HTMLIFrameElement).contentDocument ?? null;

  const collectFields = (root: Document | ShadowRoot): Field[] =>
    Array.from(root.querySelectorAll("*")).flatMap((el) => {
      const inner = request?.auto ? el.shadowRoot : innerRoot(el);
      return inner ? collectFields(inner) : isFillable(el) ? [el] : [];
    });

  const deepActiveElement = (): Element | null => {
    let active = doc.activeElement;
    for (let inner = active && innerRoot(active); inner?.activeElement; inner = innerRoot(active!)) {
      active = inner.activeElement;
    }
    return active;
  };

  const describeField = (el: Field): string => {
    const labelFor = el.id
      ? (el.getRootNode() as Document | ShadowRoot).querySelector(`label[for="${CSS.escape(el.id)}"]`)
      : null;
    return (
      el.getAttribute("aria-label")?.trim() ||
      labelFor?.textContent?.trim() ||
      el.closest("label")?.textContent?.trim() ||
      el.getAttribute("placeholder")?.trim() ||
      el.getAttribute("name")?.trim() ||
      (typeOf(el) === "textarea" ? "Text area" : typeOf(el) === "password" ? "Password" : "Text input")
    );
  };

  const toWords = (text: string): string =>
    text
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .replace(/[^a-zA-Z0-9]+/g, " ")
      .trim()
      .toLowerCase();

  /** Everything a field says about itself, as words. */
  const wordsOf = (el: Field): string =>
    toWords(
      [
        el.getAttribute("name"),
        el.id,
        el.getAttribute("placeholder"),
        el.getAttribute("autocomplete"),
        describeField(el),
      ].join(" "),
    );

  /** The page itself declares this as the username/email box. */
  const isDeclaredIdentity = (el: Field): boolean =>
    typeOf(el) === "email" || /\b(username|email)\b/i.test(el.getAttribute("autocomplete") ?? "");

  /**
   * Only `type="password"` counts as a password box. Among readable fields, search/comment and username/email
   * words beat token words. `user` and `account` alone do not: `user[api_key]` still asks for a key.
   */
  const kindOf = (el: Field): FieldKind => {
    if (typeOf(el) === "password") return "password";
    if (isDeclaredIdentity(el)) return "identity";
    const words = wordsOf(el);
    if (typeOf(el) === "search" || freeTextWords.test(words)) return "freeText";
    if (nameWords.test(words)) return "identity";
    if (tokenWords.test(words) && !tokenDetailWords.test(words)) return "token";
    return accountWords.test(words) ? "identity" : "neutral";
  };

  const isSecretField = (el: Field): boolean => ["password", "token"].includes(kindOf(el));

  const notLoginWords =
    /\b(otp\d*|one ?time|2 ?fa|mfa|totp|two factor|verification|security code|authenticator|captcha|pin|new|confirm|repeat|optional)\b/;
  const isAutofillable = (el: Field): boolean =>
    el.value === "" &&
    !(el.maxLength > 0 && el.maxLength <= 8) &&
    el.getAttribute("inputmode") !== "numeric" &&
    !notLoginWords.test(wordsOf(el)) &&
    (isSecretField(el) || kindOf(el) === "identity");

  const active = deepActiveElement();
  const fields = collectFields(doc).filter((el) => !request?.auto || isAutofillable(el));

  const summarize = (el: Field): TargetFieldSummary => ({
    found: true,
    label: describeField(el),
    inputType: typeOf(el),
    isFocused: el === active,
  });

  const roleOf = (keyName: string): KeyRole => {
    // Any other name is a token. It also matches a field labelled with the same words (`shop:SHOP_CODE`).
    const ownWords = toWords(keyName.replace(/^.*:/, ""));
    return (
      keyRoles.find((role) => role.key.test(keyName)) ?? {
        field: ownWords ? new RegExp(`\\b${ownWords}\\b`) : /(?!)/,
        kind: "token",
        ownWords,
      }
    );
  };

  /** `TOKEN` must not enter "Token name", while `ACCESS_KEY_ID` belongs in "Access key ID". */
  const namesKey = (el: Field, field: RegExp, ownWords: string): boolean => {
    const words = wordsOf(el);
    return (
      field.test(words) &&
      words.split(" ").every((word) => !tokenDetailWords.test(word) || ownWords.split(" ").includes(word))
    );
  };

  /**
   * Hard boundary for every fill, focused or not. A password goes only into `type="password"`. A token goes only
   * there or into a field that asks for it by name. Nothing goes into search or comment boxes.
   */
  const accepts = (el: Field, { field, kind, ownWords = "" }: KeyRole): boolean => {
    const fieldKind = kindOf(el);
    switch (kind) {
      case "password":
        return fieldKind === "password";
      case "token":
        return ["password", "token"].includes(fieldKind) || (fieldKind === "neutral" && namesKey(el, field, ownWords));
      case "identity":
        return ["identity", "neutral"].includes(fieldKind);
      case "detail":
        return ["identity", "neutral"].includes(fieldKind) && !isDeclaredIdentity(el);
    }
  };

  const asksForToken = (el: Field): boolean => tokenWords.test(wordsOf(el));

  /** One key: the focused field if it accepts the key, else the best visible match. */
  const pickField = (keyName: string): Field | undefined => {
    const role = roleOf(keyName);
    const usable = fields.filter((el) => accepts(el, role));
    const focused = usable.find((el) => el === active);
    const byWords = usable.find((el) => role.field.test(wordsOf(el)));
    // After filling "Secret access key" that box has focus, yet `ACCESS_KEY_ID` belongs in "Access key ID".
    const hasBetterLabel = role.kind === "token" && byWords && focused && !role.field.test(wordsOf(focused));
    if (focused && !hasBetterLabel) return focused;
    switch (role.kind) {
      case "password":
        return usable.find((el) => !asksForToken(el)) ?? usable[0];
      case "token":
        return byWords ?? usable.find(asksForToken) ?? usable[0];
      case "identity":
        return (
          byWords ?? usable.find((el) => kindOf(el) === "identity") ?? (fields.length === 1 ? usable[0] : undefined)
        );
      case "detail":
        return byWords ?? (fields.length === 1 ? usable[0] : undefined);
    }
  };

  /** A group: focus is ignored, each field is used once, and a key without a clear field is left out. */
  const matchGroup = (names: string[]): Map<string, Field> => {
    const matched = new Map<string, Field>();
    const claim = (kind: KeyKind, isClear: (el: Field, words: RegExp) => boolean): void => {
      for (const name of names) {
        const role = roleOf(name);
        if (role.kind !== kind || matched.has(name)) continue;
        const el = fields.find(
          (field) => ![...matched.values()].includes(field) && accepts(field, role) && isClear(field, role.field),
        );
        if (el) matched.set(name, el);
      }
    };
    const byWords = (el: Field, words: RegExp): boolean => words.test(wordsOf(el));
    // Most specific words first: `login` also appears in `login_org`.
    claim("detail", byWords);
    claim("identity", byWords);
    // One box that takes either a username or an email.
    const hasIdentity = (): boolean => [...matched.keys()].some((name) => roleOf(name).kind === "identity");
    claim("identity", (el) => !hasIdentity() && kindOf(el) === "identity");
    claim("token", byWords);
    claim("token", asksForToken);
    claim("password", (el) => !asksForToken(el));
    claim("password", () => true);
    // Some logins take an API token in the password box.
    if (!names.some((name) => roleOf(name).kind === "password")) {
      claim("token", () => true);
    }
    return matched;
  };

  if (!request) {
    const likely = pickField("TOKEN") ?? pickField("LOGIN");
    return likely ? [{ keyName: "", ...summarize(likely) }] : [];
  }
  if (doc.location.origin !== request.origin) {
    return [];
  }

  const targets = request.group
    ? matchGroup(request.keys.map((key) => key.name))
    : new Map(
        request.keys.flatMap(({ name }) => {
          const el = pickField(name);
          return el ? [[name, el] as const] : [];
        }),
      );
  if (request.auto && ![...targets.values()].some(isSecretField)) {
    return [];
  }
  // Describe before writing: a page may re-render its labels as soon as the first value lands.
  const matches = [...targets].map(([keyName, el]) => ({ keyName, ...summarize(el) }));
  for (const { name, value } of request.keys) {
    const target = targets.get(name);
    if (target && value !== undefined) writeValue(target, value);
  }
  return matches;

  function writeValue(target: Field, value: string): void {
    const view = target.ownerDocument.defaultView ?? window;
    const proto = typeOf(target) === "textarea" ? view.HTMLTextAreaElement.prototype : view.HTMLInputElement.prototype;
    if (!request?.auto) target.focus();
    // The native setter bypasses framework overrides on the element, so React sees a changed value on `input`.
    Object.getOwnPropertyDescriptor(proto, "value")?.set?.call(target, value);
    // `composed` lets listeners outside a shadow root see the events, as they do for real typing.
    target.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    target.dispatchEvent(new Event("change", { bubbles: true }));
    // The popup holds window focus, so the page gets no blur of its own. Forms that validate or commit on blur need one.
    target.dispatchEvent(new Event("blur", { composed: true }));
    target.dispatchEvent(new Event("focusout", { bubbles: true, composed: true }));

    // Brief emerald confirmation ring that restores inline style cleanly.
    const { outline, outlineOffset } = target.style;
    target.style.outline = "2px solid #16a34a";
    target.style.outlineOffset = "1px";
    view.setTimeout(() => {
      target.style.outline = outline;
      target.style.outlineOffset = outlineOffset;
    }, 1100);
  }
}
