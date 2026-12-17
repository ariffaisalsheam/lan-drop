'use strict';

const {
  app,
  BrowserWindow,
  Tray,
  Menu,
  Notification,
  clipboard,
  shell,
  dialog,
  nativeImage,
  nativeTheme,
} = require('electron');
const fs = require('fs');
const path = require('path');
const { createLanServer, getLanUrls } = require('./server');

// Prevent Chromium AppContainer sandbox ACL crash when installed in %LOCALAPPDATA%\Programs on Windows 11
app.commandLine.appendSwitch('no-sandbox');

let mainWindow = null;
let tray = null;
let lanApp = null;
let serverInfo = null;
let isQuitting = false;
let shownTrayNotice = false;

function extractCliFilePaths(argv) {
  const startIdx = app.isPackaged ? 1 : 2;
  const candidates = [];
  for (let i = startIdx; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg || arg.startsWith('-')) continue;
    try {
      const resolved = path.resolve(arg);
      if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
        candidates.push(resolved);
      }
    } catch {
      // ignore invalid paths
    }
  }
  return candidates;
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.exit(0);
} else {
  app.on('second-instance', (_event, commandLine) => {
    const droppedPaths = extractCliFilePaths(commandLine);
    if (lanApp && droppedPaths.length > 0) {
      lanApp.importLocalFiles(droppedPaths).catch(() => {});
    }
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });
}

function getUploadDir() {
  return path.join(app.getPath('userData'), 'uploads');
}

function showWindowAndFocus() {
  if (!mainWindow || mainWindow.isDestroyed()) return;
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
}

function notifyDesktop(title, body) {
  if (!Notification || !Notification.isSupported()) return;
  if (mainWindow && mainWindow.isVisible() && mainWindow.isFocused()) return;
  try {
    const n = new Notification({
      title,
      body,
      icon: path.join(__dirname, 'build', 'icon.ico'),
    });
    n.on('click', () => showWindowAndFocus());
    n.show();
  } catch {
    // ignore notification errors
  }
}

function createWindow(port) {
  mainWindow = new BrowserWindow({
    width: 980,
    height: 800,
    minWidth: 420,
    minHeight: 540,
    title: 'LAN Drop',
    icon: path.join(__dirname, 'build', 'icon.ico'),
    autoHideMenuBar: true,
    show: false,
    backgroundColor: nativeTheme.shouldUseDarkColors ? '#0b0f17' : '#f4f5f7',
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: false,
    },
  });

  mainWindow.once('ready-to-show', () => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.show();
      mainWindow.focus();
    }
  });

  mainWindow.loadURL(`http://127.0.0.1:${port}`);

  mainWindow.on('close', (e) => {
    if (!isQuitting) {
      e.preventDefault();
      mainWindow.hide();
      if (tray && !shownTrayNotice && process.platform === 'win32') {
        shownTrayNotice = true;
        tray.displayBalloon({
          title: 'LAN Drop is still running',
          content: 'Sharing remains active in the background. Right-click the tray icon to quit.',
        });
      }
    }
  });
}

function getActivePrimaryUrl() {
  const port = serverInfo ? serverInfo.port : 3000;
  const freshUrls = getLanUrls(port);
  return freshUrls.length > 0 ? freshUrls[0].url : `http://localhost:${port}`;
}

function buildTrayMenu() {
  const primaryUrl = getActivePrimaryUrl();
  const loginSettings = app.getLoginItemSettings();
  const fileCount = lanApp ? lanApp.getState().files.length : 0;

  return Menu.buildFromTemplate([
    {
      label: `Open LAN Drop (${fileCount} shared)`,
      click: () => showWindowAndFocus(),
    },
    {
      label: `Copy LAN URL (${primaryUrl})`,
      click: () => {
        clipboard.writeText(primaryUrl);
      },
    },
    { type: 'separator' },
    {
      label: 'Share Local Files...',
      click: async () => {
        if (!lanApp) return;
        const result = await dialog.showOpenDialog({
          title: 'Select files to share on LAN Drop',
          properties: ['openFile', 'multiSelections'],
        });
        if (!result.canceled && result.filePaths.length > 0) {
          const added = await lanApp.importLocalFiles(result.filePaths);
          if (added.length > 0) showWindowAndFocus();
        }
      },
    },
    {
      label: 'Export Shared Files to Folder...',
      enabled: fileCount > 0,
      click: async () => {
        if (!lanApp) return;
        const defaultPath = path.join(app.getPath('downloads'), 'LAN Drop Shared');
        const result = await dialog.showOpenDialog({
          title: 'Choose destination folder for shared files',
          defaultPath: app.getPath('downloads'),
          properties: ['openDirectory', 'createDirectory'],
        });
        if (result.canceled || result.filePaths.length === 0) return;
        const dest = result.filePaths[0] || defaultPath;
        const { exportedCount } = await lanApp.exportReadableFiles(dest);
        if (exportedCount > 0) {
          shell.openPath(dest);
        } else {
          dialog.showMessageBox({
            type: 'info',
            title: 'LAN Drop Export',
            message: 'No unlocked, non-one-time files were available to export.',
          });
        }
      },
    },
    {
      label: 'Open Raw Storage Folder',
      click: () => {
        shell.openPath(getUploadDir());
      },
    },
    { type: 'separator' },
    {
      label: 'Launch at Windows Startup',
      type: 'checkbox',
      checked: Boolean(loginSettings.openAtLogin),
      click: (menuItem) => {
        app.setLoginItemSettings({ openAtLogin: menuItem.checked });
      },
    },
    { type: 'separator' },
    {
      label: 'Quit LAN Drop',
      click: () => {
        isQuitting = true;
        app.quit();
      },
    },
  ]);
}

function refreshTrayMenu() {
  if (!tray) return;
  const primaryUrl = getActivePrimaryUrl();
  tray.setToolTip(`LAN Drop — ${primaryUrl}`);
  tray.setContextMenu(buildTrayMenu());
}

function createTray() {
  const trayIcon = nativeImage.createFromPath(path.join(__dirname, 'build', 'tray.png'));
  tray = new Tray(trayIcon);
  refreshTrayMenu();

  tray.on('click', () => {
    if (!mainWindow) return;
    if (mainWindow.isVisible()) {
      mainWindow.focus();
    } else {
      showWindowAndFocus();
    }
  });

  tray.on('right-click', () => {
    refreshTrayMenu();
    tray.popUpContextMenu();
  });
}

app.whenReady().then(async () => {
  try {
    lanApp = createLanServer({
      port: 3000,
      uploadDir: getUploadDir(),
      htmlPath: path.join(__dirname, 'index.html'),
      onUpload: (file) => {
        refreshTrayMenu();
        if (file.senderIp && file.senderIp !== '127.0.0.1' && file.senderIp !== 'Host PC') {
          notifyDesktop('New LAN File Shared', `${file.name} from ${file.senderIp}`);
        }
      },
      onBeam: (beam) => {
        if (beam.senderIp && beam.senderIp !== '127.0.0.1') {
          const itemLabel = beam.file ? beam.file.name : beam.message || 'Shared note';
          notifyDesktop(`Incoming Beam from ${beam.senderName}`, itemLabel);
        }
      },
    });
    serverInfo = await lanApp.start(3000);

    const startupFiles = extractCliFilePaths(process.argv);
    if (startupFiles.length > 0) {
      await lanApp.importLocalFiles(startupFiles).catch(() => {});
    }

    createWindow(serverInfo.port);
    createTray();
  } catch (err) {
    dialog.showErrorBox('LAN Drop Startup Error', err.message || String(err));
    app.quit();
  }
});

app.on('before-quit', async (e) => {
  if (lanApp && !isQuitting) {
    isQuitting = true;
  }
  if (lanApp) {
    e.preventDefault();
    const toStop = lanApp;
    lanApp = null;
    await toStop.stop().catch(() => {});
    app.exit(0);
  }
});
