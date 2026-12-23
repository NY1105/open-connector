# Open Connector Vault — Chrome Extension (MV3)

On-demand Manifest V3 Chrome extension for filling Open Connector Vault keys into your own allowlisted domains.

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

## Security Properties

- **Strict domain allowlist:** Defaults to `*.nicholasyan.site` plus the vendor sites in `KNOWN_DOMAINS` (`src/domains.ts`): GitHub, GitLab, Linear, Supabase, Vercel, Stripe and Google Cloud Console. Every entry can be removed in Settings. Matching is on whole domain labels, so `notgithub.com` and `github.com.evil.com` never match. Non-allowlisted domains are blocked from inspection and injection.
- **Right field only:** Passwords go only into `type="password"` inputs, never into a readable field, even a focused one. Tokens and API keys go only there or into a field labelled for them. Keys named `*_EMAIL`, `*_USERNAME`, `*_USER` or `*_LOGIN` go to the username/email field. When no field fits, nothing is filled and **Copy** still works. Open shadow roots and same-origin iframes are searched. Cross-origin iframes are never touched.
- **Least decryption:** The page is matched first. Only keys with a visible field are decrypted.
- **Explicit action only:** Secrets are never auto-filled on page load. Decryption happens strictly on demand when you click **Fill** or **Copy**.
- **Zero plaintext secrets on disk:** Only non-secret preferences (`vaultOrigin`, `allowedDomains`, `clipboardClearSeconds`, `pinnedByHost`) are persisted in `chrome.storage.sync`. Optional bearer tokens live only in RAM (`chrome.storage.session`), and revealed secrets are discarded immediately after injection.
- **Session-cookie first:** Uses your existing signed-in `https://open-connector.nicholasyan.site` browser session (`credentials: "include"`), with one-click fallback links when sign-in (HTTP 401) or Touch ID unlock (HTTP 428) is required.
- **Navigation-race protection:** The background service worker re-reads and re-validates the live tab URL right before revealing a secret, and the injected filler checks the page origin again before writing it.
- **Keyboard shortcut:** `Alt+Shift+V` opens the Vault popup.
