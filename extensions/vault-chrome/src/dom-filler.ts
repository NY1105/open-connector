import type { TargetFieldSummary } from "./types.ts";

export interface InjectedFillResult {
  ok: boolean;
  fieldLabel?: string;
  inputType?: string;
  reason?: string;
}

/**
 * Self-contained page inspection function suitable for `chrome.scripting.executeScript`.
 * Reads only field metadata (never field values).
 */
export function injectedInspectTargetField(doc: Document = document): TargetFieldSummary {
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
  const tokenHintRegex =
    /(token|api[-_\s]?key|owner[-_\s]?key|secret|password|passcode|pass|auth|bearer|credential|code)/i;

  const isEditableField = (el: Element | null): el is HTMLInputElement | HTMLTextAreaElement => {
    if (!el) return false;
    const tag = el.tagName.toLowerCase();
    if (tag === "textarea") {
      const ta = el as HTMLTextAreaElement;
      return !ta.disabled && !ta.readOnly;
    }
    if (tag !== "input") return false;
    const input = el as HTMLInputElement;
    const type = (input.type || "text").toLowerCase();
    return !blockedTypes.has(type) && !input.disabled && !input.readOnly;
  };

  const isVisible = (el: HTMLElement): boolean => {
    const view = el.ownerDocument?.defaultView;
    if (view && typeof view.getComputedStyle === "function") {
      const style = view.getComputedStyle(el);
      if (style.display === "none" || style.visibility === "hidden" || style.opacity === "0") {
        return false;
      }
    }
    if (el.hidden || el.getAttribute("aria-hidden") === "true") {
      return false;
    }
    if (typeof el.getBoundingClientRect === "function") {
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 && rect.height === 0) {
        return false;
      }
    }
    return true;
  };

  const describeField = (el: HTMLInputElement | HTMLTextAreaElement): string => {
    const aria = el.getAttribute("aria-label")?.trim();
    if (aria) return aria;
    if (el.id) {
      const labelEl = doc.querySelector(`label[for="${CSS.escape ? CSS.escape(el.id) : el.id}"]`);
      const labelText = labelEl?.textContent?.trim();
      if (labelText) return labelText;
    }
    const parentLabel = el.closest?.("label")?.textContent?.trim();
    if (parentLabel) return parentLabel;
    const placeholder = el.getAttribute("placeholder")?.trim();
    if (placeholder) return placeholder;
    const name = el.getAttribute("name")?.trim();
    if (name) return name;
    if (el.tagName.toLowerCase() === "textarea") return "Text area";
    return (el as HTMLInputElement).type === "password" ? "Password" : "Text input";
  };

  const getDeepActiveElement = (): Element | null => {
    let active: Element | null = doc.activeElement;
    while (active && "shadowRoot" in active && active.shadowRoot?.activeElement) {
      active = active.shadowRoot.activeElement;
    }
    return active;
  };

  const active = getDeepActiveElement();
  if (isEditableField(active) && isVisible(active)) {
    return {
      found: true,
      label: describeField(active),
      inputType: active.tagName.toLowerCase() === "textarea" ? "textarea" : (active as HTMLInputElement).type || "text",
      isFocused: true,
    };
  }

  const allCandidates = Array.from(doc.querySelectorAll("input, textarea")).filter(
    (node): node is HTMLInputElement | HTMLTextAreaElement => isEditableField(node) && isVisible(node),
  );

  const passwordField = allCandidates.find(
    (el) =>
      el.tagName.toLowerCase() === "input" && ((el as HTMLInputElement).type || "text").toLowerCase() === "password",
  );
  if (passwordField) {
    return {
      found: true,
      label: describeField(passwordField),
      inputType: "password",
      isFocused: false,
    };
  }

  const tokenField = allCandidates.find((el) => {
    const label = describeField(el);
    const meta = [
      el.getAttribute("name") ?? "",
      el.getAttribute("id") ?? "",
      el.getAttribute("placeholder") ?? "",
      el.getAttribute("aria-label") ?? "",
      el.getAttribute("autocomplete") ?? "",
      label,
    ].join(" ");
    return tokenHintRegex.test(meta);
  });
  if (tokenField) {
    return {
      found: true,
      label: describeField(tokenField),
      inputType:
        tokenField.tagName.toLowerCase() === "textarea" ? "textarea" : (tokenField as HTMLInputElement).type || "text",
      isFocused: false,
    };
  }

  if (allCandidates.length === 1) {
    const single = allCandidates[0];
    return {
      found: true,
      label: describeField(single),
      inputType: single.tagName.toLowerCase() === "textarea" ? "textarea" : (single as HTMLInputElement).type || "text",
      isFocused: false,
    };
  }

  return {
    found: false,
    label: "",
    inputType: "",
    isFocused: false,
  };
}

/**
 * Self-contained page input filler suitable for `chrome.scripting.executeScript`.
 * Uses the native prototype `value` setter and resets React's `_valueTracker` when present,
 * then dispatches `input` and `change` events so React, Vue, and vanilla inputs update immediately.
 */
export function injectedFillTargetField(secretValue: string, doc: Document = document): InjectedFillResult {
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
  const tokenHintRegex =
    /(token|api[-_\s]?key|owner[-_\s]?key|secret|password|passcode|pass|auth|bearer|credential|code)/i;

  const isEditableField = (el: Element | null): el is HTMLInputElement | HTMLTextAreaElement => {
    if (!el) return false;
    const tag = el.tagName.toLowerCase();
    if (tag === "textarea") {
      const ta = el as HTMLTextAreaElement;
      return !ta.disabled && !ta.readOnly;
    }
    if (tag !== "input") return false;
    const input = el as HTMLInputElement;
    const type = (input.type || "text").toLowerCase();
    return !blockedTypes.has(type) && !input.disabled && !input.readOnly;
  };

  const isVisible = (el: HTMLElement): boolean => {
    const view = el.ownerDocument?.defaultView;
    if (view && typeof view.getComputedStyle === "function") {
      const style = view.getComputedStyle(el);
      if (style.display === "none" || style.visibility === "hidden" || style.opacity === "0") {
        return false;
      }
    }
    if (el.hidden || el.getAttribute("aria-hidden") === "true") {
      return false;
    }
    if (typeof el.getBoundingClientRect === "function") {
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 && rect.height === 0) {
        return false;
      }
    }
    return true;
  };

  const describeField = (el: HTMLInputElement | HTMLTextAreaElement): string => {
    const aria = el.getAttribute("aria-label")?.trim();
    if (aria) return aria;
    if (el.id) {
      const labelEl = doc.querySelector(`label[for="${CSS.escape ? CSS.escape(el.id) : el.id}"]`);
      const labelText = labelEl?.textContent?.trim();
      if (labelText) return labelText;
    }
    const parentLabel = el.closest?.("label")?.textContent?.trim();
    if (parentLabel) return parentLabel;
    const placeholder = el.getAttribute("placeholder")?.trim();
    if (placeholder) return placeholder;
    const name = el.getAttribute("name")?.trim();
    if (name) return name;
    if (el.tagName.toLowerCase() === "textarea") return "Text area";
    return (el as HTMLInputElement).type === "password" ? "Password" : "Text input";
  };

  const getDeepActiveElement = (): Element | null => {
    let active: Element | null = doc.activeElement;
    while (active && "shadowRoot" in active && active.shadowRoot?.activeElement) {
      active = active.shadowRoot.activeElement;
    }
    return active;
  };

  const selectTarget = (): HTMLInputElement | HTMLTextAreaElement | null => {
    const active = getDeepActiveElement();
    if (isEditableField(active) && isVisible(active)) {
      return active;
    }

    const allCandidates = Array.from(doc.querySelectorAll("input, textarea")).filter(
      (node): node is HTMLInputElement | HTMLTextAreaElement => isEditableField(node) && isVisible(node),
    );

    const passwordField = allCandidates.find(
      (el) =>
        el.tagName.toLowerCase() === "input" && ((el as HTMLInputElement).type || "text").toLowerCase() === "password",
    );
    if (passwordField) return passwordField;

    const tokenField = allCandidates.find((el) => {
      const label = describeField(el);
      const meta = [
        el.getAttribute("name") ?? "",
        el.getAttribute("id") ?? "",
        el.getAttribute("placeholder") ?? "",
        el.getAttribute("aria-label") ?? "",
        el.getAttribute("autocomplete") ?? "",
        label,
      ].join(" ");
      return tokenHintRegex.test(meta);
    });
    if (tokenField) return tokenField;

    if (allCandidates.length === 1) {
      return allCandidates[0];
    }

    return null;
  };

  const target = selectTarget();
  if (!target) {
    return { ok: false, reason: "no_target_input" };
  }

  const view = target.ownerDocument?.defaultView ?? globalThis;
  const isTextarea = target.tagName.toLowerCase() === "textarea";
  const proto = isTextarea ? view.HTMLTextAreaElement?.prototype : view.HTMLInputElement?.prototype;
  const nativeSetter = proto ? Object.getOwnPropertyDescriptor(proto, "value")?.set : undefined;

  const previousValue = target.value;
  if (typeof target.focus === "function") {
    target.focus();
  }

  if (nativeSetter) {
    nativeSetter.call(target, secretValue);
  } else {
    target.value = secretValue;
  }

  // Ensure React's internal value tracker observes a change even if value matched or was updated programmatically.
  const tracker = (target as unknown as { _valueTracker?: { setValue?(value: string): void } })._valueTracker;
  if (tracker && typeof tracker.setValue === "function") {
    tracker.setValue(previousValue === secretValue ? "" : previousValue);
  }

  const InputEventCtor = view.InputEvent;
  if (typeof InputEventCtor === "function") {
    target.dispatchEvent(
      new InputEventCtor("input", {
        bubbles: true,
        cancelable: false,
        inputType: "insertText",
        data: null,
      }),
    );
  } else {
    target.dispatchEvent(new Event("input", { bubbles: true }));
  }
  target.dispatchEvent(new Event("change", { bubbles: true }));

  // Brief emerald confirmation ring that restores inline style cleanly.
  if (target.style) {
    const prevOutline = target.style.outline;
    const prevOutlineOffset = target.style.outlineOffset;
    target.style.outline = "2px solid #16a34a";
    target.style.outlineOffset = "1px";
    view.setTimeout?.(() => {
      target.style.outline = prevOutline;
      target.style.outlineOffset = prevOutlineOffset;
    }, 1100);
  }

  return {
    ok: true,
    fieldLabel: describeField(target),
    inputType: isTextarea ? "textarea" : (target as HTMLInputElement).type || "text",
  };
}
