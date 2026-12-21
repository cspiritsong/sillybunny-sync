# SillyBunny Sync (`sillybunny-sync`, v0.5.0)

Zero-cloud, zero-dependency, LocalSend-style peer-to-peer sync extension + server plugin for SillyBunny.
Pair devices with one tap on Wi-Fi (or QR / Tailscale), see at a glance which device has newer chats, copy your library over once, and let all your devices compare and update automatically — with toggleable per-sync Restore Points and 1-click Undo if anything ever goes wrong.

## What's in v0.5

1. **Live Ahead/Behind Peer Status (`checkPeerDiffSummary`, `POST /peers/check`, `extension/src/ui.js`):**
   - Lightweight read-only encrypted checks show right on each paired device card when another machine has moved a chat ahead (e.g. **`2 chats newer on Cocoa Kestrel`** with sample filenames and a **`Sync (Pull 2)`** button), or **`Up to date`** when everything matches — zero files transferred during checks.
2. **Toggleable Auto-Backup, Inline Undo Banner & 4-Category Backup Scopes (`src/store.js`, `extension/src/ui.js`):**
   - Automatic pre-sync Restore Points are **ON by default** (can be turned OFF in **Options → Auto-backup changed files before syncing** for tight storage).
   - Post-sync banners show **`Backup saved just in case`** with a 1-click inline **`Undo`** button right beside the result.
   - Choose exactly what gets backed up (for both automatic and manual backups) via 4 clean checkboxes with live size estimates: **Chats**, **Settings & Presets**, **Characters**, and **Heavy media & vectors** (off by default). Restoring backs up your current state first (undo-of-undo), bumps local version clocks, and pauses Auto-Sync automatically.
3. **1-Click Conflict Resolver (`POST /conflicts/resolve`, `extension/src/ui.js`):**
   - Concurrent offline edits never overwrite silently (`.sync-conflict-*` copies are kept side by side). Resolve them right in the UI with **Keep Mine**, **Keep Theirs**, or **Keep Both** — with an automatic safety backup taken first.
4. **LocalSend-style masked device codenames & privacy-safe LAN beacons (`src/device-info.js`, `src/discovery.js`, `extension/src/ui.js`):**
   - Assigns a fun, masked two-word codename by default on every device (e.g. **`Mellow Tiger`**, **`Banana Split`**, **`Velvet Bunny`**, **`Sunny Mango`**) with a 1-click **Shuffle** button and inline **Rename** (real OS hostname stays strictly local unless you explicitly choose to use it).
   - Public Wi-Fi UDP beacons and unauthenticated `/hello` broadcast **only** the masked codename + generic OS/form factor — never leaking your personal name, hardware model, or library size/chat count on shared Wi-Fi. Library sizes are exchanged strictly over the AES-256-GCM encrypted channel after pairing.
5. **One-tap Wi-Fi SAS pairing + unified fallback (`src/peer-server.js`, `src/peer-client.js`, `extension/src/qr.js`):**
   - Tap **Pair** on any nearby device — the other device pops a verification prompt (`482 917 · Accept / Decline`), even as a floating notification when the drawer is closed.
   - Zero "Advertise IP" dropdown: every device stores **all** reachable addresses (LAN + Tailscale), prioritizes LAN first (preserving actual source IP during pairing), and fails over to Tailscale automatically when you leave home Wi-Fi.
   - Collapsed fallback ("Not on the same Wi-Fi?") combines QR code SVG generation, in-page QR scanning (when supported), `sbsync://` link paste, and direct Tailscale IP 1-tap connect in one place.
6. **Smart First-Time Master/Copy & 3-Device Triangle Merge (`src/diff.js`, `src/auto-sync.js`):**
   - Exchanges library file counts & sizes over the encrypted channel right after pairing so the first sync pre-selects the obvious Master — or highlights **Merge & Link Both** (zero re-downloads for identical files) when closing a 3-device triangle.
   - `AutoSyncController` stays gated while `initialSyncDone === false`, preventing accidental two-way merges before the first copy finishes. Once complete, devices unlock into automatic N-device version-vector compare & update.
   - Optional per-peer direction guard (`Two-Way` / `Master (Send Only)` / `Copy (Receive Only)`) enforced on both client and server (`403 peer_mode_send_only`).
7. **Fast, cross-platform transfer engine (`src/crypto.js`, `src/store.js`, `src/peer-client.js`, `src/peer-server.js`):**
   - **Encrypted binary framing (`SBB1` over `/sbsync/v1/blob`)** with AES-256-GCM AAD authentication and replay protection — eliminates double-base64 wire bloat (with automatic fallback to `/sbsync/v1/rpc` for older peers).
   - **Built-in `node:zlib` gzip compression** for compressible text formats (`.jsonl`, `.json`, `.txt`, `.md`, etc.) with decompression size caps.
   - **Parallel transfer pool** (4 concurrent files), **batched metadata flushes**, **smart priority order** (`settings.json` → worlds/presets → characters → newest chats first → backgrounds/assets → vectors), **Windows-safe atomic-rename retries** (`EBUSY`/`EPERM`/`EACCES`), smart **Refresh Tab vs Restart Client** notices, and optional **`Skip vectors folder`** toggle (`skipVectors`) alongside device-local `settings.json` filtering and dual opt-in `secrets.json`.

## Setup

### Desktop / Laptop / Linux / macOS / Windows / Docker / Termux (works today)
Requires Node.js >=22.13 (or Bun). Zero `npm install` needed (zero runtime dependencies).

1. **Install the UI extension (one step):** In SillyBunny, open **Extensions → Install Extension** and enter:
   ```text
   https://github.com/cspiritsong/sillybunny-sync
   ```
   *(Manual alternative: clone or copy this repo — or just `extension/` — into `<SillyBunny>/public/scripts/extensions/third-party/sillybunny-sync`.)*
2. **Install the server plugin:** Clone or copy this same repository into `<SillyBunny>/plugins/sillybunny-sync`.
3. **Enable server plugins:** Set `enableServerPlugins: true` in SillyBunny's `config.yaml` and restart SillyBunny.
4. **Pair & sync:** Open **Customize → Extensions → SillyBunny Sync** on both devices → tap **Pair** → tap **Accept** → tap **Copy**.
5. **Restart SillyBunny after syncing:** Once a sync finishes pulling files, restart the receiving SillyBunny client (and refresh your browser tab) so newly synced characters, chats, presets, and settings load cleanly.

### Android APK (current status)
Currently blocked on upstream APK support for installing server plugins (or first-class opt-in adoption into `CORE_EXTENSIONS` + `src/endpoints/`), because `DataDocumentsProvider.kt` intentionally hides `plugins/` and `network_security_config.xml` restricts Android WebView cleartext LAN HTTP.

## File Write & Concurrency Model

- **Atomic writes with integrity checks:** Every pulled or pushed file is verified against its SHA-256 digest and written to a temporary file in the destination directory before an atomic rename (`writeFileAtomic`), leaving existing files untouched if a transfer is interrupted or fails verification.
- **Generation-aware auto-sync pause:** The UI extension forwards SillyBunny's `GENERATION_STARTED`, `GENERATION_ENDED`, and `GENERATION_STOPPED` events to the server plugin so `AutoSyncController` pauses background sync during active replies and resumes once generation finishes.
- **Boundary with SillyBunny's internal lock:** Because a SillyBunny server plugin runs outside core's internal `chat-file-lock.js` mutex, `sillybunny-sync` does not hold SillyBunny's in-process chat lock directly. Instead, atomic rename + generation-time pausing prevents torn files during normal use, and true concurrent offline edits on two devices are preserved side by side as `.sync-conflict-*` files rather than silently overwritten.

## Checks

```bash
npm run check
npm test
```
