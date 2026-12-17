# LAN Drop — Zero-Cloud Local Network File Share

Fast, zero-cloud file sharing and clipboard notes over your local Wi-Fi or Ethernet network. Stream files up to **1 GB** (`1,073,741,824` bytes) directly between devices with no external servers, no accounts, and no RAM buffering.

## Features

- **Direct Streaming & Resumable Transfers (Up to 1 GB):** Streams uploads and downloads directly to/from disk with HTTP `Range` support, live speed/ETA progress, automatic chunked upload resume for large files (`> 8 MB`), parallel small-file uploads, retry/clear controls, and disk-space checks.
- **Folder Drop & `Ctrl+V` Paste:** Drop entire folders or choose them via the folder picker, or press `Ctrl+V` anywhere in the app to upload clipboard screenshots/files or paste text straight into Notes.
- **Multi-File Streaming ZIP Download:** Select specific files (or download all unlocked files) as a single `.zip` archive streamed directly from disk without buffering in RAM.
- **Targeted "Beam to Device":** Push a file, note, or quick message directly to any connected LAN device (or all devices) with an instant incoming popup, chime, and desktop notification.
- **Per-File Passcode Lock:** Protect individual files with an optional passcode. Locked files prompt for and verify the passcode before downloading, previewing, or deleting.
- **Auto-Expiry & 1-Time Burn:** Set files to auto-expire (`1 min`, `5 min`, `15 min`, `1 hour`, or `24 hours`) with live countdown badges and automatic background cleanup, or enable **Delete after 1st download** (`1-TIME`) with Range/concurrency protection.
- **Dark Mode, Thumbnails & Rich Preview:** Built-in Light/Dark theme toggle, image thumbnails, type filter chips (`All`, `Media`, `Docs & Code`, `Archives`, `Locked`), sorting, and a Preview modal with Next/Previous keyboard navigation (`←` / `→`) and formatted JSON/text viewing.
- **Smart Notes & Offline-Safe Clipboard:** Auto-links URLs inside multi-line notes, generates QR codes per note, and includes a cross-origin clipboard fallback that works over `http://192.168.x.x` on phones and laptops.
- **Host Admin Panel & PIN Lock:** Persistent settings (`Read-Only` mode, max file limit, Guest PIN, blocked IPs), live SSE PIN re-challenge, per-IP auth rate limiting, disk free-space telemetry, and activity logs.
- **Windows Desktop App (`Electron`):** System tray controls with live LAN URL refresh, **Share Local Files...**, **Export Shared Files to Folder...**, desktop notifications on incoming shares/beams, and CLI/drag-onto-exe file sharing.

## Project Structure

- [server.js](server.js) — Zero-dependency Node.js HTTP/SSE server (`http`, `fs`, `os`, `crypto`, `zlib`).
- [index.html](index.html) — Self-contained web UI (drag-and-drop queue, dark mode, preview/beam/passcode modals, QR generator, admin panel).
- [electron-main.js](electron-main.js) — Electron desktop wrapper with system tray, local import/export, and desktop notifications.
- [test.js](test.js) — Automated integration and unit test suite (`node --test`).
- [start.bat](start.bat) — One-click Windows launcher for the standalone server.

## Quick Start

### Option 1: Standalone Web Server (Node.js)

```powershell
npm run web
```

Or double-click `start.bat` on Windows. Open `http://localhost:3000` (or scan the displayed QR code / LAN URL from any phone or laptop on the same network).

### Option 2: Desktop App (Electron)

```powershell
npm install
npm start
```

### Build Windows Installer (`.exe`)

```powershell
npm run build:win
```

Outputs are generated in `dist/` (`LAN Drop Setup 1.1.0.exe` and `dist/win-unpacked/LAN Drop.exe`).

## CLI Options (`server.js`)

```powershell
node server.js --port 8080 --pin 1234 --max-mb 1024
```

- `--port, -p <number>` — Custom port (default: `3000`).
- `--pin <code>` — Require a PIN from any device accessing the web app.
- `--dir <path>` — Custom folder for shared uploads (default: `./uploads`).
- `--max-mb <number>` — Maximum upload size in MB (default: `1024` / 1 GB).
- `--admin-user <username>` — Custom admin username.
- `--admin-pass <password>` — Custom admin password.

## Running Tests

```powershell
npm test
```

## Windows Firewall Tip

If another device on the same Wi-Fi cannot reach `http://192.168.x.x:3000`, allow Node.js / LAN Drop on **Private networks** when Windows Defender Firewall prompts, and ensure your Wi-Fi network profile in Windows Settings is set to **Private**.
