# SillyBunny Sync (`v0.6.1`)

Local, zero-cloud sync for SillyBunny. Move chats, characters, presets, and settings between your devices over Wi-Fi, Tailscale, or offline `.zip` bundles — with zero external dependencies.

## Features

- **Wi-Fi & Tailscale peer-to-peer sync (Desktop / Linux / macOS / Windows / Docker / Termux):**
  - Masked two-word device names by default on shared Wi-Fi, with 1-tap pairing and 6-digit verification codes (plus QR, `sbsync://` links, and Tailscale fallback).
  - Live ahead/behind status on paired devices without transferring files.
  - Selective sync scopes (**Chats**, **Settings & Presets**, **Characters**, **Media & Vectors**) and device-local screen layout filtering so desktop and phone don't fight over UI layout.
  - Encrypted binary transfers with gzip compression, chunked streaming for large files (up to 500 MB), and a Cancel button for active jobs.
  - Automatic pre-sync restore points, 1-click Undo, and side-by-side chat conflict comparison (**Compare**, **Keep Mine**, **Keep Theirs**, **Keep Both**).
- **Offline File Bundle mode (Android APK & plugin-less installs):**
  - Export your chats and character cards to a `.zip` bundle and import it on another device through SillyBunny's built-in routes — no server plugin required.
  - Skips identical chats, fast-forwards one-sided updates, preserves both copies on concurrent edits, and never overwrites existing character cards.

## Setup

Requires Node.js >= 22.13 or Bun. No `npm install` needed.

### Desktop / Laptop / Docker / Termux (live Wi-Fi & Tailscale sync)

1. In SillyBunny, open **Extensions → Install Extension** and enter:
   ```text
   https://github.com/cspiritsong/sillybunny-sync
   ```
2. Install the companion server plugin and enable server plugins in `config.yaml` with one command from inside the installed extension folder:
   ```bash
   node scripts/install-plugin.mjs
   ```
   *(Supports `--dry-run`, `--dir /path/to/SillyBunny`, `--no-config`, and `--uninstall`. Backs up `config.yaml` before editing.)*
3. Restart SillyBunny.
4. Open **Extensions → SillyBunny Sync** on both devices, tap **Pair**, confirm the 6-digit code, and run your first sync.

### Android APK (or without the server plugin)

1. Install the extension from the URL above in **Extensions → Install Extension**.
2. Open **Extensions → SillyBunny Sync** and use **Offline File Bundle** to **Export Bundle (.zip)** on one device and **Import Bundle (.zip)** on the other.
   *(Desktop users with the server plugin active can also access Offline File Bundle under the collapsed **Offline File Bundle (Android / Manual)** section.)*

## Safety & Concurrency

- **Atomic writes & SHA-256 verification:** Incoming files are hashed and written to a temporary file before atomic rename.
- **No silent overwrites:** Concurrent offline edits are saved side by side (`.sync-conflict-*`) and can be compared and resolved in the UI.
- **Generation-aware Auto-Sync:** Pauses background sync while SillyBunny is actively generating a reply and resumes when done.
- **API keys opt-in:** `secrets.json` is never synced unless explicitly enabled on both devices.
- **Reload after sync:** Because SillyBunny caches characters and settings in memory, restart SillyBunny (or refresh the tab for small chat-only updates) after pulling changes.

## SillyBunny v2.0 RC2 Notes

- **`privateAddressWhitelist` when `listen: true`:** SillyBunny v2.0 RC2 (ST 1.20.1) defaults `privateAddressWhitelist.mode` to `auto`, which turns on when `listen: true` or user accounts are enabled in `config.yaml`. Loopback and Tailscale (`100.64.0.0/10`) stay allowed, while LAN ranges such as `192.168.0.0/16` are blocked for server-side HTTP requests and extension git remotes unless listed under `privateAddressWhitelist.allowedRanges`.
- **World Info `characterFilter` across versions:** SillyBunny v2.0 RC2 (ST 1.20.1) saves World Info `characterFilter` in a new array format that ST 1.19 / SillyBunny v2.0 RC1 cannot read. Keep both devices on the same version (or uncheck **Settings & Presets** / avoid syncing `worlds/` between RC1 and RC2) until both devices are updated.

## Checks

```bash
npm run check
npm test
```
