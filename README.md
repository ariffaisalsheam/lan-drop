# LAN Drop — Zero-Cloud Local Network File Share

Fast, zero-cloud file sharing and clipboard notes over your local Wi-Fi or Ethernet network. Stream files up to **1 GB** (`1,073,741,824` bytes) directly between devices with no external servers, no accounts, and no RAM buffering.

## Features

- **Direct Streaming Transfers (Up to 1 GB):** Streams uploads and downloads directly to/from disk with HTTP `Range` support, live speed/ETA progress, and automatic cleanup of aborted `.part` uploads.
- **Per-File Passcode Lock:** Protect individual files with an optional passcode. Locked files prompt for and verify the passcode in-app (for both downloads and inline previews) as well as via a browser prompt for direct/QR links.
- **Auto-Expiry & 1-Time Burn:** Set files to auto-expire (`1 min`, `5 min`, `15 min`, `1 hour`, or `24 hours`) with live countdown badges and automatic background cleanup, or enable **Delete after 1st download** (`1-TIME`).
- **Real-Time LAN Sync:** Uses Server-Sent Events (SSE) to sync shared files, clipboard notes, and connected LAN devices in real time.
- **Inline Preview & QR Sharing:** Preview images, video, audio, PDFs, and text/JSON directly in the browser, or share any file or the server URL via a built-in QR code.
- **Host Admin Panel & PIN Lock:** Optional global guest PIN (`--pin`) plus an Admin Panel to view stats/activity logs, toggle Read-Only mode, block/unblock IPs, adjust max file size, and purge files or notes.
- **Desktop App & CLI Server:** Run as a Windows desktop app with system tray support (`electron-main.js`) or as a standalone Node.js web server (`server.js`).

## Project Structure

- [server.js](server.js) — Zero-dependency Node.js HTTP/SSE server (`http`, `fs`, `os`, `crypto`).
- [index.html](index.html) — Self-contained web UI (drag-and-drop queue, passcode & preview modals, QR generator, admin panel).
- [electron-main.js](electron-main.js) — Electron desktop wrapper with system tray integration.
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

Outputs are generated in `dist/` (`LAN Drop Setup 1.0.0.exe` and `dist/win-unpacked/LAN Drop.exe`).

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
