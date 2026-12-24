# Open Connector Vault — Chrome Extension (MV3)

Manifest V3 Chrome extension for filling Open Connector Vault keys into your own allowlisted domains.

## Build & Load Unpacked

```bash
npm run build:vault-extension
```

1. Open `chrome://extensions` in Chrome.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `extensions/vault-chrome/dist`.

To build directly into a custom unpacked directory:

```bash
node scripts/build-vault-extension.ts --out /path/to/open-connector-vault-extension
```

## Credential Groups

Keys in the same scope and folder show as one group with a **Fill group** button. It fills every member that has a visible field. On a multi-step login, click it again on the next step. Each member can still be filled or copied alone.

- **Automatic:** keys that share a prefix and end in a login role, with at least one identity and one secret: `OWNER_EMAIL` + `OWNER_PASSWORD` + `OWNER_ORG_SLUG`, or `USERNAME` + `PASSWORD` + `ACCOUNT_ID`.
- **Explicit:** keys named `<group>:<NAME>`, for any other names: `shop:SHOP_CODE` + `shop:PIN`. Each one fills a field that uses the same words.

Groups are derived from key names. Nothing extra is stored in the Vault.

## Auto-fill On Page Load

On `https://*.nicholasyan.site`, an empty sign-in field is filled when the page loads, with that host's sign-in key and its username. Turn it off in Settings. It never submits the form.

- **Boundary:** HTTPS on `nicholasyan.site` and its subdomains, top-level frame only, and never a sandboxed document such as published user content. This is fixed in `isAutofillUrl` and checked in the service worker from browser-supplied sender data, before the Vault is contacted. The Vault's own origin is skipped.
- **No secret in the content script:** It only reports that a field exists. The service worker writes the value into the exact document that asked.
- **Sign-in keys only:** `src/autofill-policy.ts` is stricter than the popup. The key must sit in this host's own folder, be named like a sign-in key (`OWNER_KEY`, `ADMIN_PASSWORD`, `ACCESS_KEY`), and have no equal. API keys, URLs and backend passwords never qualify. Pin a key to choose it yourself. Otherwise, or with a locked Vault, nothing happens.
- **Fields:** Empty password, token and username/email fields. One-time-code, new-password, search and unlabelled fields are skipped.
- **Once:** It looks for a late-rendered field for 5 seconds, fills once per page load or route, and leaves a field alone after you clear it.

## Security Properties

- **Strict domain allowlist:** Defaults to `*.nicholasyan.site` plus the vendor sites in `KNOWN_DOMAINS` (`src/domains.ts`): GitHub, GitLab, Linear, Supabase, Vercel, Stripe and Google Cloud Console. Every entry can be removed in Settings. Matching is on whole domain labels, so `notgithub.com` and `github.com.evil.com` never match. Non-allowlisted domains are blocked from inspection and injection.
- **Right field only:** Passwords go only into `type="password"` inputs, never into a readable field, even a focused one. Tokens and API keys go only there or into a field labelled for them. Keys named `*_EMAIL`, `*_USERNAME`, `*_USER` or `*_LOGIN` go to the username/email field. When no field fits, nothing is filled and **Copy** still works. Open shadow roots and same-origin iframes are searched. Cross-origin iframes are never touched.
- **Least decryption:** The page is matched first. Only keys with a visible field are decrypted.
- **Explicit action elsewhere:** Outside `*.nicholasyan.site`, decryption happens only when you click **Fill** or **Copy**.
- **Closed message channel:** Only the extension's own pages can ask for a fill, a copy or a settings change. A content script can only ask for a page-load fill.
- **Zero plaintext secrets on disk:** Only non-secret preferences (`vaultOrigin`, `allowedDomains`, `clipboardClearSeconds`, `pinnedByHost`, `autofillOnLoad`) are persisted in `chrome.storage.sync`. Optional bearer tokens live only in RAM (`chrome.storage.session`), and revealed secrets are discarded immediately after injection.
- **Session-cookie first:** Uses your existing signed-in `https://open-connector.nicholasyan.site` browser session (`credentials: "include"`), with one-click fallback links when sign-in (HTTP 401) or Touch ID unlock (HTTP 428) is required.
- **Navigation-race protection:** The background service worker re-reads and re-validates the live tab URL right before revealing a secret, and the injected filler checks the page origin again before writing it.
- **Keyboard shortcut:** `Alt+Shift+V` opens the Vault popup.
