'use strict';

const { app, BrowserWindow, Tray, Menu, clipboard, shell, dialog, nativeImage } = require('electron');
const path = require('path');
const { createLanServer } = require('./server');

// Prevent Chromium AppContainer sandbox ACL crash when installed in %LOCALAPPDATA%\Programs on Windows 11
app.commandLine.appendSwitch('no-sandbox');

let mainWindow = null;
let tray = null;
let lanApp = null;
let serverInfo = null;
let isQuitting = false;
let shownTrayNotice = false;

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.exit(0);
} else {
  app.on('second-instance', () => {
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

function createWindow(port) {
  mainWindow = new BrowserWindow({
    width: 960,
    height: 780,
    minWidth: 420,
    minHeight: 540,
    title: 'LAN Drop',
    icon: path.join(__dirname, 'build', 'icon.ico'),
    autoHideMenuBar: true,
    show: false,
    backgroundColor: '#f6f4ef',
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

function buildTrayMenu() {
  const primaryUrl =
    serverInfo && serverInfo.urls && serverInfo.urls.length > 0
      ? serverInfo.urls[0].url
      : `http://localhost:${serverInfo ? serverInfo.port : 3000}`;

  const loginSettings = app.getLoginItemSettings();

  return Menu.buildFromTemplate([
    {
      label: 'Open LAN Drop',
      click: () => {
        if (mainWindow) {
          mainWindow.show();
          mainWindow.focus();
        }
      },
    },
    {
      label: `Copy LAN URL (${primaryUrl})`,
      click: () => {
        clipboard.writeText(primaryUrl);
      },
    },
    {
      label: 'Open Uploads Folder',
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

function createTray() {
  const trayIcon = nativeImage.createFromPath(path.join(__dirname, 'build', 'tray.png'));
  tray = new Tray(trayIcon);
  tray.setToolTip('LAN Drop — Local Network File Share');
  tray.setContextMenu(buildTrayMenu());

  tray.on('click', () => {
    if (!mainWindow) return;
    if (mainWindow.isVisible()) {
      mainWindow.focus();
    } else {
      mainWindow.show();
    }
  });
}

app.whenReady().then(async () => {
  try {
    lanApp = createLanServer({
      port: 3000,
      uploadDir: getUploadDir(),
      htmlPath: path.join(__dirname, 'index.html'),
    });
    serverInfo = await lanApp.start(3000);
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
