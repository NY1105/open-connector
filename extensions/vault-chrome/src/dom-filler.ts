import type { TargetFieldSummary } from "./types.ts";

export interface FieldFillRequest {
  /** Vault key name. Decides whether the value belongs in a username/email field or in a secret field. */
  keyName: string;
  value: string;
  /** Origin verified by the service worker. A page that navigated elsewhere in the meantime is never filled. */
  origin: string;
}

/**
 * Self-contained page function for `chrome.scripting.executeScript`: find the target field and, when `fill`
 * is given, write the value into it. With `fill: null` it only reads field metadata, never field values.
 *
 * Searches the top document, open shadow roots and same-origin iframes. A cross-origin iframe exposes no
 * `contentDocument`, so it can never be inspected or filled.
 */
export function injectedTargetField(fill: FieldFillRequest | null, doc: Document = document): TargetFieldSummary {
  type Field = HTMLInputElement | HTMLTextAreaElement;
  type FieldKind = "secret" | "identity" | "neutral";

  const notFound: TargetFieldSummary = { found: false, label: "", inputType: "", isFocused: false };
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
  const identityKeyRegex = /(e?mail|user_?name|user|login)$/i;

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

  const kindOf = (el: Field): FieldKind => {
    if (typeOf(el) === "password") return "secret";
    const autocomplete = el.getAttribute("autocomplete") ?? "";
    if (typeOf(el) === "email" || /\b(username|email)\b/i.test(autocomplete)) return "identity";
    const meta = [el.getAttribute("name"), el.id, el.getAttribute("placeholder"), autocomplete, describeField(el)].join(
      " ",
    );
    if (secretHintRegex.test(meta)) return "secret";
    return identityHintRegex.test(meta) ? "identity" : "neutral";
  };

  const active = deepActiveElement();
  const fields = collectFields(doc);

  /**
   * The focused field wins unless it is the wrong kind: a password must never land in a focused email box
   * (where it would be readable), nor a username in the password box.
   */
  const pickField = (wanted: "secret" | "identity"): Field | undefined => {
    if (isFillable(active) && [wanted, "neutral"].includes(kindOf(active))) return active;
    return (
      (wanted === "secret" ? fields.find((el) => typeOf(el) === "password") : undefined) ??
      fields.find((el) => kindOf(el) === wanted) ??
      (fields.length === 1 && kindOf(fields[0]) === "neutral" ? fields[0] : undefined)
    );
  };

  const target = fill
    ? pickField(identityKeyRegex.test(fill.keyName) ? "identity" : "secret")
    : (pickField("secret") ?? pickField("identity"));
  if (!target || (fill && doc.location.origin !== fill.origin)) {
    return notFound;
  }

  const summary: TargetFieldSummary = {
    found: true,
    label: describeField(target),
    inputType: typeOf(target),
    isFocused: target === active,
  };
  if (!fill) {
    return summary;
  }

  const view = target.ownerDocument.defaultView ?? window;
  const proto = typeOf(target) === "textarea" ? view.HTMLTextAreaElement.prototype : view.HTMLInputElement.prototype;
  target.focus();
  // The native setter bypasses framework overrides on the element, so React sees a changed value on `input`.
  Object.getOwnPropertyDescriptor(proto, "value")?.set?.call(target, fill.value);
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

  return summary;
}
