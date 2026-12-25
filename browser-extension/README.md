# Minuki Browser Shield (MV3 Extension)

100% offline browser protection powered by pure-Rust WebAssembly (`minuki-intel` + `tirion-tools/libmaillookalike`):

- **Fake CAPTCHA & ClickFix Guard:** Blocks websites from secretly writing PowerShell / `mshta` / `curl | bash` attack commands into your clipboard and warns when a fake "Verify you are human" overlay instructs you to press `Win+R` or paste commands.
- **Checkout Credit Card Skimmer Guard (Magecart):** Activates automatically on checkout pages, keeps typed card numbers strictly in volatile per-tab RAM (never stored, never logged, wiped on navigation), and synchronously blocks unrecognized third-party scripts from exfiltrating card digits via `fetch`, `XHR`, `sendBeacon`, `WebSocket`, `Image.src`, or hidden forms.
- **Look-alike & IDN Spoof Check:** Runs Chromium 156 IDN spoof detection, brand lookalike checks, redirector unwrapping, and Ed25519-signed offline blocklist lookups via `tirion-tools/libmaillookalike`.

Zero cloud lookups, zero URL telemetry, zero `npm`/`webpack` build dependencies.

## Build the Wasm Engine

```bash
rustup target add wasm32-unknown-unknown
./browser-extension/build.sh
```

## Load Locally

- **Chrome / Edge / Brave:** Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `browser-extension/`.
- **Firefox:** Open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on**, and select `browser-extension/manifest.json`.
- **Safari (macOS & iOS):**
  ```bash
  xcrun safari-web-extension-converter ./browser-extension --project-location ./packaging/safari --app-name "Minuki Browser Shield"
  ```
