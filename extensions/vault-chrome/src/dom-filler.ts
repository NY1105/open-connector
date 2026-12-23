import type { TargetFieldSummary } from "./types.ts";

export interface FieldRequest {
  /** Origin verified by the service worker. A page that navigated elsewhere in the meantime is never touched. */
  origin: string;
  /** Keys filled together as one credential group. Each goes only into a field that clearly asks for it. */
  group: boolean;
  /** Without a `value`, a key is only matched to its field. Nothing is written. */
  keys: { name: string; value?: string }[];
}

export interface FieldMatch extends TargetFieldSummary {
  keyName: string;
}

/**
 * Self-contained page function for `chrome.scripting.executeScript`: match keys to visible fields and write the
 * values that were given. Returns the matched keys only. With `null` it describes the likely target field.
 * Never reads field values.
 *
 * Searches the top document, open shadow roots and same-origin iframes. A cross-origin iframe exposes no
 * `contentDocument`, so it can never be inspected or filled.
 */
export function injectedFillFields(request: FieldRequest | null, doc: Document = document): FieldMatch[] {
  type Field = HTMLInputElement | HTMLTextAreaElement;
  type FieldKind = "secret" | "identity" | "neutral";
  type KeyKind = "secret" | "identity" | "detail";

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
  const secretHintRegex =
    /(token|api[-_\s]?key|owner[-_\s]?key|secret|password|passcode|pass|auth|bearer|credential|code)/i;
  const identityHintRegex = /(e-?mail|user[-_\s]?(name|id)|login)/i;
  /** Key role -> the words a field uses to ask for it. The first match wins. */
  const keyRoles: { key: RegExp; field: RegExp; kind: KeyKind }[] = [
    { key: /mail$/i, field: /e-?mail/i, kind: "identity" },
    { key: /(user_?name|user_id|user|login)$/i, field: /user|login/i, kind: "identity" },
    { key: /pass(word|code|phrase)$/i, field: /pass/i, kind: "secret" },
    { key: /account(_s?id)?$/i, field: /account/i, kind: "detail" },
    {
      key: /(org|organization|tenant|workspace|team|company)(_(id|slug|name))?$|subdomain$/i,
      field: /\b(org|organi[sz]ation|tenant|workspace|team|company|subdomain)/i,
      kind: "detail",
    },
    { key: /region$/i, field: /region/i, kind: "detail" },
    { key: /project_(id|ref)$/i, field: /project/i, kind: "detail" },
    { key: /(token|key|secret)$/i, field: /token|key|secret/i, kind: "secret" },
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
      const inner = innerRoot(el);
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

  /** Everything a field says about itself, for matching by words. */
  const metaOf = (el: Field): string =>
    [
      el.getAttribute("name"),
      el.id,
      el.getAttribute("placeholder"),
      el.getAttribute("autocomplete"),
      describeField(el),
    ].join(" ");

  /** The page itself declares this as the username/email box. */
  const isDeclaredIdentity = (el: Field): boolean =>
    typeOf(el) === "email" || /\b(username|email)\b/i.test(el.getAttribute("autocomplete") ?? "");

  const kindOf = (el: Field): FieldKind => {
    if (typeOf(el) === "password") return "secret";
    if (isDeclaredIdentity(el)) return "identity";
    const meta = metaOf(el);
    if (secretHintRegex.test(meta)) return "secret";
    return identityHintRegex.test(meta) ? "identity" : "neutral";
  };

  const active = deepActiveElement();
  const fields = collectFields(doc);

  const summarize = (el: Field): TargetFieldSummary => ({
    found: true,
    label: describeField(el),
    inputType: typeOf(el),
    isFocused: el === active,
  });

  const roleOf = (keyName: string): { field: RegExp; kind: KeyKind } =>
    keyRoles.find((role) => role.key.test(keyName)) ?? {
      // An unknown name in an explicit group (`owner:SHOP_CODE`) matches a field that uses the same words.
      field: new RegExp(
        keyName
          .replace(/^.*:/, "")
          .split(/[^a-z0-9]+/i)
          .filter(Boolean)
          .join("[^a-z0-9]*") || "(?!)",
        "i",
      ),
      kind: "secret",
    };

  /** A secret never goes into a readable username/email box, and nothing else goes into a password box. */
  const isSafe = (el: Field, kind: KeyKind): boolean => {
    if (kind === "secret") return kindOf(el) !== "identity";
    return typeOf(el) !== "password" && !(kind === "detail" && isDeclaredIdentity(el));
  };

  /** One key: the focused field wins unless it is the wrong kind, then the best visible match. */
  const pickField = (kind: KeyKind, words?: RegExp): Field | undefined => {
    const wanted = kind === "detail" ? "neutral" : kind;
    if (isFillable(active) && [wanted, "neutral"].includes(kindOf(active))) return active;
    return (
      (kind === "secret" ? fields.find((el) => typeOf(el) === "password") : undefined) ??
      (kind === "detail"
        ? fields.find((el) => isSafe(el, kind) && words?.test(metaOf(el)))
        : fields.find((el) => kindOf(el) === wanted)) ??
      (fields.length === 1 && kindOf(fields[0]) === "neutral" ? fields[0] : undefined)
    );
  };

  /** A group: focus is ignored, each field is used once, and a key without a clear field is left out. */
  const matchGroup = (names: string[]): Map<string, Field> => {
    const matched = new Map<string, Field>();
    const free = fields.filter((el) => !["search", "textarea"].includes(typeOf(el)) && !/search/i.test(metaOf(el)));
    const claim = (name: string, el: Field | undefined): void => {
      if (!el) return;
      matched.set(name, el);
      free.splice(free.indexOf(el), 1);
    };
    // Details first: their words are specific, while `login` or `user` also appears in `login_org` or `user-region`.
    const detailsFirst = [
      ...names.filter((name) => roleOf(name).kind === "detail"),
      ...names.filter((name) => roleOf(name).kind !== "detail"),
    ];
    for (const name of detailsFirst) {
      const { field, kind } = roleOf(name);
      claim(
        name,
        free.find((el) => isSafe(el, kind) && field.test(metaOf(el))),
      );
    }
    // Second pass: a username box that takes an email, and a password box with an unusual label.
    for (const name of names.filter((entry) => !matched.has(entry))) {
      const { kind, field } = roleOf(name);
      if (kind === "identity" && !names.some((entry) => matched.has(entry) && roleOf(entry).kind === "identity")) {
        claim(
          name,
          free.find((el) => kindOf(el) === "identity"),
        );
      } else if (field.test("password")) {
        claim(
          name,
          free.find((el) => typeOf(el) === "password"),
        );
      }
    }
    return matched;
  };

  if (!request) {
    const likely = pickField("secret") ?? pickField("identity");
    return likely ? [{ keyName: "", ...summarize(likely) }] : [];
  }
  if (doc.location.origin !== request.origin) {
    return [];
  }

  const targets = request.group
    ? matchGroup(request.keys.map((key) => key.name))
    : new Map(
        request.keys.flatMap(({ name }) => {
          const { kind, field } = roleOf(name);
          const el = pickField(kind, field);
          return el ? [[name, el] as const] : [];
        }),
      );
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
    target.focus();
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
