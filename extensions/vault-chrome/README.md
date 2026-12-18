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

## Security Properties

- **Strict domain allowlist:** Defaults to `*.nicholasyan.site` (editable in Settings). Non-allowlisted domains are blocked from inspection and injection.
- **Explicit action only:** Secrets are never auto-filled on page load. Decryption happens strictly on demand when you click **Fill** or **Copy**.
- **Zero plaintext secrets on disk:** Only non-secret preferences (`vaultOrigin`, `allowedDomains`, `clipboardClearSeconds`, `pinnedByHost`) are persisted in `chrome.storage.sync`. Optional bearer tokens live only in RAM (`chrome.storage.session`), and revealed secrets are discarded immediately after injection.
- **Session-cookie first:** Uses your existing signed-in `https://open-connector.nicholasyan.site` browser session (`credentials: "include"`), with one-click fallback links when sign-in (HTTP 401) or Touch ID unlock (HTTP 428) is required.
- **Navigation-race protection:** The background service worker re-reads and re-validates the live tab URL right before revealing and injecting any secret.
- **Keyboard shortcut:** `Alt+Shift+V` opens the Vault popup.
