'use strict';

const http = require('http');
const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const zlib = require('zlib');

const DEFAULT_MAX_BYTES = 1024 * 1024 * 1024; // 1 GB (1,073,741,824 bytes)
const MAX_NOTE_LENGTH = 65536; // 64 KB text snippet limit
const RESUMABLE_STALE_MS = 24 * 60 * 60 * 1000; // 24 hours

const MIME_MAP = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.csv': 'text/csv; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.yaml': 'text/yaml; charset=utf-8',
  '.yml': 'text/yaml; charset=utf-8',
  '.log': 'text/plain; charset=utf-8',
  '.py': 'text/plain; charset=utf-8',
  '.ts': 'text/plain; charset=utf-8',
  '.tsx': 'text/plain; charset=utf-8',
  '.jsx': 'text/plain; charset=utf-8',
  '.sh': 'text/plain; charset=utf-8',
  '.bat': 'text/plain; charset=utf-8',
  '.ps1': 'text/plain; charset=utf-8',
  '.pdf': 'application/pdf',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm',
  '.mov': 'video/quicktime',
  '.mkv': 'video/x-matroska',
  '.mp3': 'audio/mpeg',
  '.wav': 'audio/wav',
  '.ogg': 'audio/ogg',
  '.m4a': 'audio/mp4',
  '.flac': 'audio/flac',
  '.zip': 'application/zip',
  '.7z': 'application/x-7z-compressed',
  '.rar': 'application/vnd.rar',
  '.tar': 'application/x-tar',
  '.gz': 'application/gzip',
  '.apk': 'application/vnd.android.package-archive',
  '.exe': 'application/vnd.microsoft.portable-executable',
};

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32Chunk(buf, prev = 0) {
  if (typeof zlib.crc32 === 'function') {
    return zlib.crc32(buf, prev) >>> 0;
  }
  let crc = (prev ^ 0xffffffff) >>> 0;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function computeFileCrc32(filePath) {
  return new Promise((resolve, reject) => {
    let crc = 0;
    const s = fs.createReadStream(filePath, { highWaterMark: 1024 * 1024 });
    s.on('data', (chunk) => {
      crc = crc32Chunk(chunk, crc);
    });
    s.on('error', reject);
    s.on('end', () => resolve(crc >>> 0));
  });
}

function toDosDateTime(dateObj) {
  const d = dateObj instanceof Date && !Number.isNaN(dateObj.getTime()) ? dateObj : new Date();
  const year = Math.max(1980, Math.min(2107, d.getFullYear()));
  const dosDate = ((year - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
  const dosTime = (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1);
  return { dosTime, dosDate };
}

function buildZipLocalHeader(nameBuf, size, crc32, dateObj) {
  const { dosTime, dosDate } = toDosDateTime(dateObj);
  const buf = Buffer.alloc(30 + nameBuf.length);
  buf.writeUInt32LE(0x04034b50, 0); // Local file header signature
  buf.writeUInt16LE(20, 4); // Version needed to extract (2.0)
  buf.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
  buf.writeUInt16LE(0, 8); // Compression method: 0 (Store)
  buf.writeUInt16LE(dosTime, 10);
  buf.writeUInt16LE(dosDate, 12);
  buf.writeUInt32LE(crc32 >>> 0, 14);
  buf.writeUInt32LE(size >>> 0, 18);
  buf.writeUInt32LE(size >>> 0, 22);
  buf.writeUInt16LE(nameBuf.length, 26);
  buf.writeUInt16LE(0, 28); // Extra field length
  nameBuf.copy(buf, 30);
  return buf;
}

function buildZipCentralHeader(nameBuf, size, crc32, localOffset, dateObj) {
  const { dosTime, dosDate } = toDosDateTime(dateObj);
  const buf = Buffer.alloc(46 + nameBuf.length);
  buf.writeUInt32LE(0x02014b50, 0); // Central directory file header signature
  buf.writeUInt16LE(20, 4); // Version made by
  buf.writeUInt16LE(20, 6); // Version needed to extract
  buf.writeUInt16LE(0x0800, 8); // UTF-8 filename flag
  buf.writeUInt16LE(0, 10); // Store
  buf.writeUInt16LE(dosTime, 12);
  buf.writeUInt16LE(dosDate, 14);
  buf.writeUInt32LE(crc32 >>> 0, 16);
  buf.writeUInt32LE(size >>> 0, 20);
  buf.writeUInt32LE(size >>> 0, 24);
  buf.writeUInt16LE(nameBuf.length, 28);
  buf.writeUInt16LE(0, 30); // Extra length
  buf.writeUInt16LE(0, 32); // Comment length
  buf.writeUInt16LE(0, 34); // Disk number start
  buf.writeUInt16LE(0, 36); // Internal file attributes
  buf.writeUInt32LE(0, 38); // External file attributes
  buf.writeUInt32LE(localOffset >>> 0, 42);
  nameBuf.copy(buf, 46);
  return buf;
}

function buildZipEndRecord(entryCount, centralSize, centralOffset) {
  const buf = Buffer.alloc(22);
  buf.writeUInt32LE(0x06054b50, 0); // End of central directory signature
  buf.writeUInt16LE(0, 4); // Number of this disk
  buf.writeUInt16LE(0, 6); // Disk where central directory starts
  buf.writeUInt16LE(entryCount, 8);
  buf.writeUInt16LE(entryCount, 10);
  buf.writeUInt32LE(centralSize >>> 0, 12);
  buf.writeUInt32LE(centralOffset >>> 0, 16);
  buf.writeUInt16LE(0, 20); // Comment length
  return buf;
}

function deduplicateFilename(name, usedLowerSet) {
  let candidate = name;
  const ext = path.extname(name);
  const stem = ext ? name.slice(0, -ext.length) : name;
  let counter = 2;
  while (usedLowerSet.has(candidate.toLowerCase())) {
    candidate = `${stem} (${counter})${ext}`;
    counter += 1;
  }
  usedLowerSet.add(candidate.toLowerCase());
  return candidate;
}

async function getDiskStats(dirPath) {
  if (typeof fsp.statfs !== 'function') {
    return { freeDiskBytes: null, totalDiskBytes: null };
  }
  try {
    const s = await fsp.statfs(dirPath);
    const bsize = Number(s.bsize) || 4096;
    const freeDiskBytes = Number(s.bavail ?? s.bfree) * bsize;
    const totalDiskBytes = Number(s.blocks) * bsize;
    return {
      freeDiskBytes: Number.isFinite(freeDiskBytes) ? freeDiskBytes : null,
      totalDiskBytes: Number.isFinite(totalDiskBytes) ? totalDiskBytes : null,
    };
  } catch {
    return { freeDiskBytes: null, totalDiskBytes: null };
  }
}

function getMimeType(filename) {
  const ext = path.extname(filename).toLowerCase();
  return MIME_MAP[ext] || 'application/octet-stream';
}

function sanitizeFilename(rawName) {
  let decoded = String(rawName || 'file');
  try {
    decoded = decodeURIComponent(decoded);
  } catch {
    // Keep raw string if malformed URI component
  }
  const base = path.basename(decoded.replace(/\\/g, '/'));
  const cleaned = base
    .replace(/[\x00-\x1f\x7f<>:"/\\|?*]+/g, '_')
    .replace(/^\.+/, '')
    .trim();
  const finalName = cleaned || 'shared-file';
  return finalName.slice(0, 200);
}

function getLanUrls(port) {
  const interfaces = os.networkInterfaces();
  const candidates = [];

  for (const [ifaceName, addrs] of Object.entries(interfaces)) {
    if (!addrs) continue;
    for (const addr of addrs) {
      if (addr.family !== 'IPv4' || addr.internal) continue;
      if (addr.address.startsWith('169.254.')) continue; // Skip link-local APIPA

      const lowerName = ifaceName.toLowerCase();
      let priority = 50;
      if (addr.address.startsWith('192.168.')) priority = 10;
      else if (addr.address.startsWith('10.')) priority = 20;
      else if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(addr.address)) priority = 30;

      if (
        lowerName.includes('virtual') ||
        lowerName.includes('vmware') ||
        lowerName.includes('vbox') ||
        lowerName.includes('hyper-v') ||
        lowerName.includes('wsl') ||
        lowerName.includes('vethernet') ||
        lowerName.includes('docker')
      ) {
        priority += 100;
      } else if (lowerName.includes('wi-fi') || lowerName.includes('wifi') || lowerName.includes('wlan')) {
        priority -= 5;
      } else if (lowerName.includes('ethernet')) {
        priority -= 3;
      }

      candidates.push({
        iface: ifaceName,
        address: addr.address,
        url: `http://${addr.address}:${port}`,
        priority,
      });
    }
  }

  candidates.sort((a, b) => a.priority - b.priority);
  return candidates.map(({ iface, address, url }) => ({ iface, address, url }));
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 131072) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Request body too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(text ? JSON.parse(text) : {});
      } catch {
        reject(Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function parseRangeHeader(rangeHeader, fileSize) {
  if (!rangeHeader || !rangeHeader.startsWith('bytes=')) return null;
  const spec = rangeHeader.slice(6).split(',')[0].trim();
  const dashIdx = spec.indexOf('-');
  if (dashIdx === -1) return 'invalid';

  const startStr = spec.slice(0, dashIdx).trim();
  const endStr = spec.slice(dashIdx + 1).trim();

  let start;
  let end;

  if (startStr === '') {
    const suffixLength = Number(endStr);
    if (!Number.isInteger(suffixLength) || suffixLength <= 0) return 'invalid';
    start = Math.max(0, fileSize - suffixLength);
    end = fileSize - 1;
  } else {
    start = Number(startStr);
    end = endStr === '' ? fileSize - 1 : Number(endStr);
    if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end < start) {
      return 'invalid';
    }
    if (start >= fileSize) return 'unsatisfiable';
    end = Math.min(end, fileSize - 1);
  }

  return { start, end };
}

function formatClientIp(req) {
  const raw = req.socket?.remoteAddress || '';
  if (raw.startsWith('::ffff:')) return raw.slice(7);
  if (raw === '::1') return '127.0.0.1';
  return raw || 'unknown';
}

function parseUserAgent(uaRaw) {
  const ua = String(uaRaw || '');
  let osName = 'Device';
  if (/Android/i.test(ua)) osName = 'Android';
  else if (/iPhone/i.test(ua)) osName = 'iPhone';
  else if (/iPad/i.test(ua)) osName = 'iPad';
  else if (/Windows/i.test(ua)) osName = 'Windows';
  else if (/Macintosh|Mac OS X/i.test(ua)) osName = 'macOS';
  else if (/Linux/i.test(ua)) osName = 'Linux';

  let browser = '';
  if (/Edg\//i.test(ua)) browser = 'Edge';
  else if (/OPR\//i.test(ua)) browser = 'Opera';
  else if (/Chrome\//i.test(ua) && !/Edg\//i.test(ua)) browser = 'Chrome';
  else if (/Firefox\//i.test(ua)) browser = 'Firefox';
  else if (/Safari\//i.test(ua) && !/Chrome\//i.test(ua)) browser = 'Safari';

  return browser ? `${osName} · ${browser}` : osName;
}

function sanitizeDisplayName(rawName) {
  if (!rawName) return '';
  return String(rawName)
    .replace(/[\x00-\x1f\x7f<>]+/g, '')
    .trim()
    .slice(0, 40);
}

function safeCompare(a, b) {
  const hashA = crypto.createHash('sha256').update(String(a || '')).digest();
  const hashB = crypto.createHash('sha256').update(String(b || '')).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function createLanServer(options = {}) {
  const uploadDir = path.resolve(options.uploadDir || path.join(__dirname, 'uploads'));
  const htmlPath = path.resolve(options.htmlPath || path.join(__dirname, 'index.html'));
  const hasExplicitMaxBytes = Number.isFinite(options.maxBytes);
  const hasExplicitPin = options.pin !== undefined && options.pin !== null && options.pin !== '';
  const hasExplicitReadOnly = typeof options.readOnly === 'boolean';

  let currentMaxBytes = hasExplicitMaxBytes ? options.maxBytes : DEFAULT_MAX_BYTES;
  let currentPin = hasExplicitPin ? String(options.pin) : '';
  let readOnly = hasExplicitReadOnly ? Boolean(options.readOnly) : false;

  const adminUser = String(options.adminUser || process.env.ADMIN_USER || 'admin');
  const adminPass = String(options.adminPass || process.env.ADMIN_PASS || '007sheam');
  const maxAuthFailures = Number.isFinite(options.maxAuthFailures) ? options.maxAuthFailures : 8;
  const authWindowMs = Number.isFinite(options.authWindowMs) ? options.authWindowMs : 60000;
  const authBlockMs = Number.isFinite(options.authBlockMs) ? options.authBlockMs : 30000;
  const metaPath = path.join(uploadDir, '.meta.json');

  const startedAt = Date.now();
  const sseClients = new Map();
  const adminTokens = new Map();
  const blockedIps = new Set();
  const burningIds = new Set();
  const authFailures = new Map();
  const resumableSessions = new Map();
  const activityLog = [];
  let files = [];
  let notes = [];
  let metaWriteChain = Promise.resolve();

  function checkAuthRateLimit(ip) {
    const entry = authFailures.get(ip);
    if (!entry) return null;
    const now = Date.now();
    if (entry.blockedUntil && entry.blockedUntil > now) {
      return Math.ceil((entry.blockedUntil - now) / 1000);
    }
    if (now - entry.firstAt > authWindowMs) {
      authFailures.delete(ip);
      return null;
    }
    return null;
  }

  function recordAuthFailure(ip) {
    const now = Date.now();
    let entry = authFailures.get(ip);
    if (!entry || now - entry.firstAt > authWindowMs) {
      entry = { count: 0, firstAt: now, blockedUntil: 0 };
    }
    entry.count += 1;
    if (entry.count >= maxAuthFailures) {
      entry.blockedUntil = now + authBlockMs;
    }
    authFailures.set(ip, entry);
  }

  function clearAuthFailures(ip) {
    authFailures.delete(ip);
  }

  function logActivity(type, ip, detail) {
    activityLog.unshift({
      id: crypto.randomUUID(),
      time: new Date().toISOString(),
      type,
      ip: ip || 'system',
      detail,
    });
    if (activityLog.length > 100) activityLog.length = 100;
  }

  function isAdmin(req) {
    const token = req.headers['x-admin-token'];
    return typeof token === 'string' && adminTokens.has(token);
  }

  function verifyRecordPass(record, candidatePass) {
    if (!record.passHash) return true;
    if (!candidatePass) return false;
    const candidateHash = crypto.createHash('sha256').update(String(candidatePass)).digest('hex');
    return safeCompare(candidateHash, record.passHash);
  }

  function publicFile(f) {
    const { passHash, crc32, ...rest } = f;
    return { ...rest, hasPassword: Boolean(passHash) };
  }

  function publicFiles() {
    return files.map(publicFile);
  }

  let nextExpiryTimeout = null;

  function scheduleNextExpirySweep() {
    if (nextExpiryTimeout) {
      clearTimeout(nextExpiryTimeout);
      nextExpiryTimeout = null;
    }
    let soonest = Infinity;
    for (const f of files) {
      if (!f.expiresAt) continue;
      const ts = new Date(f.expiresAt).getTime();
      if (Number.isFinite(ts) && ts < soonest) soonest = ts;
    }
    if (!Number.isFinite(soonest)) return;
    const delay = Math.max(0, Math.min(soonest - Date.now() + 20, 2147483647));
    nextExpiryTimeout = setTimeout(() => {
      nextExpiryTimeout = null;
      sweepExpiredFiles().catch(() => {});
    }, delay);
    if (nextExpiryTimeout.unref) nextExpiryTimeout.unref();
  }

  async function cleanStaleResumableParts() {
    try {
      const entries = await fsp.readdir(uploadDir, { withFileTypes: true });
      const now = Date.now();
      for (const entry of entries) {
        if (entry.isFile() && entry.name.startsWith('resumable_') && entry.name.endsWith('.part')) {
          const full = path.join(uploadDir, entry.name);
          try {
            const st = await fsp.stat(full);
            if (now - st.mtimeMs > RESUMABLE_STALE_MS) {
              await fsp.unlink(full).catch(() => {});
            }
          } catch {
            // ignore
          }
        }
      }
    } catch {
      // ignore
    }
  }

  async function sweepExpiredFiles() {
    const now = Date.now();
    const expired = files.filter((f) => f.expiresAt && new Date(f.expiresAt).getTime() <= now);
    if (expired.length === 0) {
      scheduleNextExpirySweep();
      return;
    }

    const expiredIds = new Set(expired.map((f) => f.id));
    files = files.filter((f) => !expiredIds.has(f.id));
    for (const id of expiredIds) burningIds.delete(id);
    await Promise.all(
      expired.map((f) => fsp.unlink(path.join(uploadDir, `${f.id}.bin`)).catch(() => {}))
    );
    await persistMetadata();
    for (const f of expired) {
      logActivity('expire', 'system', `Expired ${f.name}`);
    }
    broadcast('files', { files: publicFiles() });
    scheduleNextExpirySweep();
  }

  const expiryTimer = setInterval(() => {
    sweepExpiredFiles().catch(() => {});
    cleanStaleResumableParts().catch(() => {});
  }, 30000);
  if (expiryTimer.unref) expiryTimer.unref();

  function getConnectedUsers() {
    return Array.from(sseClients.values()).map(({ id, ip, device, name, connectedAt }) => ({
      id,
      ip,
      device,
      name,
      connectedAt,
    }));
  }

  async function ensureStorage() {
    await fsp.mkdir(uploadDir, { recursive: true });
    // Clean up any leftover non-resumable partial uploads from interrupted runs
    const entries = await fsp.readdir(uploadDir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isFile() && entry.name.endsWith('.part') && !entry.name.startsWith('resumable_')) {
        await fsp.unlink(path.join(uploadDir, entry.name)).catch(() => {});
      }
    }
    await cleanStaleResumableParts();

    try {
      const raw = await fsp.readFile(metaPath, 'utf8');
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed.files)) {
        const verified = [];
        for (const item of parsed.files) {
          if (!item || typeof item.id !== 'string' || !/^[a-f0-9-]+$/i.test(item.id)) continue;
          const filePath = path.join(uploadDir, `${item.id}.bin`);
          try {
            const stat = await fsp.stat(filePath);
            if (stat.isFile()) {
              verified.push({
                ...item,
                size: stat.size,
                downloads: Number.isFinite(item.downloads) ? item.downloads : 0,
              });
            }
          } catch {
            // Skip missing backing binary
          }
        }
        files = verified;
      }
      if (Array.isArray(parsed.notes)) {
        notes = parsed.notes.slice(0, 50);
      }
      if (parsed.settings && typeof parsed.settings === 'object') {
        if (!hasExplicitMaxBytes && Number.isFinite(parsed.settings.maxBytes) && parsed.settings.maxBytes >= 1024 * 1024) {
          currentMaxBytes = parsed.settings.maxBytes;
        }
        if (!hasExplicitReadOnly && typeof parsed.settings.readOnly === 'boolean') {
          readOnly = parsed.settings.readOnly;
        }
        if (!hasExplicitPin && typeof parsed.settings.pin === 'string') {
          currentPin = parsed.settings.pin;
        }
        if (Array.isArray(parsed.settings.blockedIps)) {
          for (const ip of parsed.settings.blockedIps) {
            if (typeof ip === 'string' && ip.trim()) blockedIps.add(ip.trim());
          }
        }
      }
    } catch {
      files = [];
      notes = [];
    }
    await sweepExpiredFiles();
  }

  function persistMetadata() {
    const snapshot = JSON.stringify(
      {
        files,
        notes,
        settings: {
          maxBytes: currentMaxBytes,
          readOnly,
          pin: currentPin,
          blockedIps: Array.from(blockedIps),
        },
      },
      null,
      2
    );
    const tmpPath = `${metaPath}.tmp`;
    metaWriteChain = metaWriteChain
      .then(async () => {
        await fsp.writeFile(tmpPath, snapshot, 'utf8');
        await fsp.rename(tmpPath, metaPath);
      })
      .catch((err) => {
        console.error('Failed to persist metadata:', err.message);
      });
    return metaWriteChain;
  }

  function broadcast(eventName, data) {
    const payload = `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
    let removedAny = false;
    for (const clientRes of sseClients.keys()) {
      try {
        clientRes.write(payload);
      } catch {
        sseClients.delete(clientRes);
        removedAny = true;
      }
    }
    if (removedAny && eventName !== 'users') {
      broadcast('users', { users: getConnectedUsers() });
    }
  }

  function isAuthorized(req, urlObj) {
    if (!currentPin) return true;
    const headerPin = req.headers['x-pin'];
    const queryPin = urlObj.searchParams.get('pin');
    return headerPin === currentPin || queryPin === currentPin;
  }

  async function buildAdminState() {
    const totalBytes = files.reduce((acc, f) => acc + (f.size || 0), 0);
    const totalDownloads = files.reduce((acc, f) => acc + (f.downloads || 0), 0);
    const disk = await getDiskStats(uploadDir);
    return {
      files: publicFiles(),
      notes,
      users: getConnectedUsers(),
      blockedIps: Array.from(blockedIps),
      settings: {
        maxBytes: currentMaxBytes,
        readOnly,
        pin: currentPin,
        pinEnabled: Boolean(currentPin),
      },
      stats: {
        totalBytes,
        totalDownloads,
        fileCount: files.length,
        noteCount: notes.length,
        userCount: sseClients.size,
        uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
        freeDiskBytes: disk.freeDiskBytes,
        totalDiskBytes: disk.totalDiskBytes,
      },
      activityLog: activityLog.slice(0, 50),
    };
  }

  async function exportReadableFiles(destDir) {
    await sweepExpiredFiles();
    await fsp.mkdir(destDir, { recursive: true });
    const usedNames = new Set();
    let exportedCount = 0;
    for (const record of files) {
      if (record.passHash || record.burnAfterDownload) continue;
      const src = path.join(uploadDir, `${record.id}.bin`);
      try {
        await fsp.access(src);
        const outName = deduplicateFilename(record.name, usedNames);
        await fsp.copyFile(src, path.join(destDir, outName));
        exportedCount += 1;
      } catch {
        // skip missing
      }
    }
    return { exportedCount, destDir };
  }

  async function importLocalFiles(filePaths) {
    const imported = [];
    for (const srcPath of filePaths) {
      try {
        const stat = await fsp.stat(srcPath);
        if (!stat.isFile() || stat.size > currentMaxBytes) continue;
        const safeName = sanitizeFilename(path.basename(srcPath));
        const id = crypto.randomUUID();
        const destPath = path.join(uploadDir, `${id}.bin`);
        await fsp.copyFile(srcPath, destPath);
        const crc32 = await computeFileCrc32(destPath);
        const record = {
          id,
          name: safeName,
          size: stat.size,
          mime: getMimeType(safeName),
          createdAt: new Date().toISOString(),
          senderIp: 'Host PC',
          downloads: 0,
          burnAfterDownload: false,
          expiresAt: null,
          passHash: '',
          crc32,
        };
        files.unshift(record);
        imported.push(publicFile(record));
        logActivity('upload', 'Host PC', `Shared local file ${safeName} (${stat.size} B)`);
      } catch {
        // skip unreadable
      }
    }
    if (imported.length > 0) {
      await persistMetadata();
      broadcast('files', { files: publicFiles() });
    }
    return imported;
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const clientIp = formatClientIp(req);

    // Serve main HTML page
    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      try {
        const html = await fsp.readFile(htmlPath);
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': html.length,
          'Cache-Control': 'no-cache',
        });
        res.end(html);
      } catch (err) {
        sendJson(res, 500, { error: 'Could not read index.html', detail: err.message });
      }
      return;
    }

    // Public server info (does not expose files when PIN is set)
    if (req.method === 'GET' && pathname === '/api/info') {
      const address = server.address();
      const activePort = address && typeof address === 'object' ? address.port : options.port || 3000;
      const disk = await getDiskStats(uploadDir);
      sendJson(res, 200, {
        maxBytes: currentMaxBytes,
        readOnly,
        port: activePort,
        hostName: os.hostname(),
        urls: getLanUrls(activePort),
        pinRequired: Boolean(currentPin),
        authorized: isAuthorized(req, urlObj) || isAdmin(req),
        uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
        freeDiskBytes: disk.freeDiskBytes,
        totalDiskBytes: disk.totalDiskBytes,
      });
      return;
    }

    // Admin authentication (rate-limited per IP)
    if (req.method === 'POST' && pathname === '/api/admin/login') {
      const retrySec = checkAuthRateLimit(clientIp);
      if (retrySec !== null) {
        sendJson(
          res,
          429,
          { ok: false, error: `Too many failed attempts. Try again in ${retrySec}s.` },
          { 'Retry-After': String(retrySec) }
        );
        return;
      }
      try {
        const body = await readJsonBody(req);
        if (safeCompare(body.username, adminUser) && safeCompare(body.password, adminPass)) {
          clearAuthFailures(clientIp);
          const token = crypto.randomBytes(24).toString('hex');
          adminTokens.set(token, { user: adminUser, createdAt: Date.now() });
          if (adminTokens.size > 20) {
            const oldestKey = adminTokens.keys().next().value;
            adminTokens.delete(oldestKey);
          }
          logActivity('admin', clientIp, 'Admin signed in');
          sendJson(res, 200, { ok: true, token, user: adminUser });
        } else {
          recordAuthFailure(clientIp);
          logActivity('auth_fail', clientIp, 'Failed admin login attempt');
          sendJson(res, 401, { ok: false, error: 'Invalid admin username or password' });
        }
      } catch (err) {
        sendJson(res, err.statusCode || 400, { error: err.message });
      }
      return;
    }

    if (req.method === 'POST' && pathname === '/api/admin/logout') {
      const token = req.headers['x-admin-token'];
      if (typeof token === 'string') adminTokens.delete(token);
      sendJson(res, 200, { ok: true });
      return;
    }

    // Admin API routes
    if (pathname.startsWith('/api/admin/')) {
      if (!isAdmin(req)) {
        sendJson(res, 401, { error: 'Admin authentication required' });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/admin/state') {
        sendJson(res, 200, await buildAdminState());
        return;
      }

      if (req.method === 'POST' && pathname === '/api/admin/settings') {
        try {
          const body = await readJsonBody(req);
          const prevPin = currentPin;
          if (typeof body.readOnly === 'boolean') {
            readOnly = body.readOnly;
          }
          if (typeof body.maxBytes === 'number' && Number.isFinite(body.maxBytes) && body.maxBytes >= 1024 * 1024) {
            currentMaxBytes = Math.min(body.maxBytes, 4 * 1024 * 1024 * 1024);
          }
          if (typeof body.pin === 'string') {
            currentPin = body.pin.trim().slice(0, 20);
          }
          await persistMetadata();
          logActivity(
            'settings',
            clientIp,
            `Updated settings (readOnly=${readOnly}, max=${Math.round(currentMaxBytes / (1024 * 1024))}MB, pin=${currentPin ? 'ON' : 'OFF'})`
          );
          broadcast('settings', {
            maxBytes: currentMaxBytes,
            readOnly,
            pinRequired: Boolean(currentPin),
          });

          // If PIN was newly enabled or changed, challenge existing unauthorized SSE streams
          if (currentPin && currentPin !== prevPin) {
            let challengedAny = false;
            for (const [clientRes, info] of sseClients.entries()) {
              if (!info.isAdmin && info.pin !== currentPin) {
                try {
                  clientRes.write(`event: pin_required\ndata: ${JSON.stringify({ pinRequired: true })}\n\n`);
                  clientRes.end();
                } catch {
                  // ignore
                }
                sseClients.delete(clientRes);
                challengedAny = true;
              }
            }
            if (challengedAny) {
              broadcast('users', { users: getConnectedUsers() });
            }
          }

          sendJson(res, 200, await buildAdminState());
        } catch (err) {
          sendJson(res, err.statusCode || 400, { error: err.message });
        }
        return;
      }

      const kickMatch = pathname.match(/^\/api\/admin\/users\/([a-f0-9-]+)\/kick$/i);
      if (req.method === 'POST' && kickMatch) {
        const targetId = kickMatch[1];
        let kicked = null;
        for (const [clientRes, info] of sseClients.entries()) {
          if (info.id === targetId) {
            kicked = info;
            try {
              clientRes.write(`event: kicked\ndata: ${JSON.stringify({ reason: 'Disconnected by admin' })}\n\n`);
              clientRes.end();
            } catch {
              // ignore
            }
            sseClients.delete(clientRes);
            break;
          }
        }
        if (!kicked) {
          sendJson(res, 404, { error: 'Connected user not found' });
          return;
        }
        logActivity('kick', clientIp, `Disconnected ${kicked.name || kicked.device} (${kicked.ip})`);
        broadcast('users', { users: getConnectedUsers() });
        sendJson(res, 200, { ok: true, users: getConnectedUsers() });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/admin/block') {
        try {
          const body = await readJsonBody(req);
          const targetIp = String(body.ip || '').trim();
          const action = body.action === 'unblock' ? 'unblock' : 'block';
          if (!targetIp) {
            sendJson(res, 400, { error: 'IP address is required' });
            return;
          }
          if (action === 'block') {
            blockedIps.add(targetIp);
            for (const [clientRes, info] of sseClients.entries()) {
              if (info.ip === targetIp) {
                try {
                  clientRes.write(`event: kicked\ndata: ${JSON.stringify({ reason: 'Blocked by admin' })}\n\n`);
                  clientRes.end();
                } catch {
                  // ignore
                }
                sseClients.delete(clientRes);
              }
            }
            broadcast('users', { users: getConnectedUsers() });
            logActivity('block', clientIp, `Blocked IP ${targetIp}`);
          } else {
            blockedIps.delete(targetIp);
            logActivity('unblock', clientIp, `Unblocked IP ${targetIp}`);
          }
          await persistMetadata();
          sendJson(res, 200, { blockedIps: Array.from(blockedIps), users: getConnectedUsers() });
        } catch (err) {
          sendJson(res, err.statusCode || 400, { error: err.message });
        }
        return;
      }

      if (req.method === 'DELETE' && pathname === '/api/admin/files') {
        const oldFiles = files;
        files = [];
        burningIds.clear();
        await Promise.all(
          oldFiles.map((item) => fsp.unlink(path.join(uploadDir, `${item.id}.bin`)).catch(() => {}))
        );
        await persistMetadata();
        logActivity('purge', clientIp, `Admin purged ${oldFiles.length} file(s)`);
        broadcast('files', { files: publicFiles() });
        sendJson(res, 200, { cleared: oldFiles.length });
        return;
      }

      if (req.method === 'DELETE' && pathname === '/api/admin/notes') {
        const cleared = notes.length;
        notes = [];
        await persistMetadata();
        logActivity('purge', clientIp, `Admin cleared ${cleared} note(s)`);
        broadcast('notes', { notes });
        sendJson(res, 200, { cleared });
        return;
      }

      sendJson(res, 404, { error: 'Admin endpoint not found' });
      return;
    }

    // Block check for regular API routes
    if (pathname.startsWith('/api/') && blockedIps.has(clientIp) && !isAdmin(req)) {
      sendJson(res, 403, { error: 'Access blocked by admin' });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/auth') {
      const retrySec = checkAuthRateLimit(clientIp);
      if (retrySec !== null) {
        sendJson(
          res,
          429,
          { ok: false, error: `Too many failed attempts. Try again in ${retrySec}s.` },
          { 'Retry-After': String(retrySec) }
        );
        return;
      }
      try {
        const body = await readJsonBody(req);
        if (!currentPin || safeCompare(String(body.pin || ''), currentPin)) {
          clearAuthFailures(clientIp);
          sendJson(res, 200, { ok: true });
        } else {
          recordAuthFailure(clientIp);
          sendJson(res, 401, { ok: false, error: 'Incorrect PIN' });
        }
      } catch (err) {
        sendJson(res, err.statusCode || 400, { error: err.message });
      }
      return;
    }

    // Enforce PIN on remaining API routes if configured
    if (pathname.startsWith('/api/') && !isAuthorized(req, urlObj) && !isAdmin(req)) {
      sendJson(res, 401, { error: 'PIN required' });
      return;
    }

    // SSE stream for instant LAN device synchronization & connected users
    if (req.method === 'GET' && pathname === '/api/events') {
      await sweepExpiredFiles();
      req.setTimeout(0);
      res.setTimeout(0);
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });

      const clientInfo = {
        id: crypto.randomUUID(),
        ip: clientIp,
        device: parseUserAgent(req.headers['user-agent']),
        name: sanitizeDisplayName(urlObj.searchParams.get('name')),
        connectedAt: new Date().toISOString(),
        pin: urlObj.searchParams.get('pin') || req.headers['x-pin'] || '',
        isAdmin: isAdmin(req),
      };
      sseClients.set(res, clientInfo);

      const users = getConnectedUsers();
      res.write(
        `event: sync\ndata: ${JSON.stringify({
          files: publicFiles(),
          notes,
          users,
          selfId: clientInfo.id,
          readOnly,
          maxBytes: currentMaxBytes,
          pinRequired: Boolean(currentPin),
        })}\n\n`
      );
      broadcast('users', { users });

      const keepAlive = setInterval(() => {
        try {
          res.write(': ping\n\n');
        } catch {
          clearInterval(keepAlive);
          if (sseClients.delete(res)) {
            broadcast('users', { users: getConnectedUsers() });
          }
        }
      }, 25000);

      req.on('close', () => {
        clearInterval(keepAlive);
        if (sseClients.delete(res)) {
          broadcast('users', { users: getConnectedUsers() });
        }
      });
      return;
    }

    // Targeted Beam to a specific LAN device (or 'all')
    if (req.method === 'POST' && pathname === '/api/beam') {
      try {
        const body = await readJsonBody(req);
        const targetUserId = String(body.targetUserId || '').trim();
        const fileId = body.fileId ? String(body.fileId) : '';
        const noteId = body.noteId ? String(body.noteId) : '';
        const message = sanitizeDisplayName(body.message || '');
        const senderName = sanitizeDisplayName(body.senderName || '') || clientIp;

        if (!targetUserId) {
          sendJson(res, 400, { error: 'targetUserId is required' });
          return;
        }

        const fileObj = fileId ? files.find((f) => f.id === fileId) : null;
        const noteObj = noteId ? notes.find((n) => n.id === noteId) : null;
        if (!fileObj && !noteObj && !message) {
          sendJson(res, 400, { error: 'Nothing to beam (provide fileId, noteId, or message)' });
          return;
        }

        const beamPayload = {
          id: crypto.randomUUID(),
          senderName,
          senderIp: clientIp,
          sentAt: new Date().toISOString(),
          message,
          file: fileObj ? publicFile(fileObj) : null,
          note: noteObj || null,
        };

        let delivered = 0;
        for (const [clientRes, info] of sseClients.entries()) {
          if (targetUserId === 'all' || info.id === targetUserId) {
            try {
              clientRes.write(`event: beam\ndata: ${JSON.stringify(beamPayload)}\n\n`);
              delivered += 1;
            } catch {
              // ignore
            }
          }
        }

        if (delivered === 0) {
          sendJson(res, 404, { error: 'Target device is no longer connected' });
          return;
        }

        logActivity(
          'beam',
          clientIp,
          `Beamed ${fileObj ? fileObj.name : noteObj ? 'a note' : 'a ping'} to ${targetUserId === 'all' ? 'all devices' : delivered + ' device'}`
        );
        if (typeof options.onBeam === 'function') {
          try {
            options.onBeam(beamPayload);
          } catch {
            // ignore
          }
        }
        sendJson(res, 200, { ok: true, delivered });
      } catch (err) {
        sendJson(res, err.statusCode || 400, { error: err.message });
      }
      return;
    }

    // List connected users
    if (req.method === 'GET' && pathname === '/api/users') {
      sendJson(res, 200, { users: getConnectedUsers() });
      return;
    }

    // List files
    if (req.method === 'GET' && pathname === '/api/files') {
      await sweepExpiredFiles();
      sendJson(res, 200, { files: publicFiles(), maxBytes: currentMaxBytes, readOnly });
      return;
    }

    // Stream multi-file .zip archive without buffering in RAM
    if (req.method === 'GET' && pathname === '/api/files/zip') {
      await sweepExpiredFiles();
      req.setTimeout(0);
      res.setTimeout(0);

      const idsParam = urlObj.searchParams.get('ids');
      const requestedIds = idsParam
        ? new Set(
            idsParam
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean)
          )
        : null;

      const candidates = files.filter((f) => {
        if (requestedIds && !requestedIds.has(f.id)) return false;
        if (f.burnAfterDownload) return false;
        if (f.passHash && !isAdmin(req)) return false;
        return true;
      });

      if (candidates.length === 0) {
        sendJson(res, 404, { error: 'No eligible unlocked files available to archive.' });
        return;
      }

      const entries = [];
      const usedNames = new Set();
      for (const record of candidates) {
        const filePath = path.join(uploadDir, `${record.id}.bin`);
        try {
          const stat = await fsp.stat(filePath);
          if (!stat.isFile() || stat.size > 0xffffffff) continue;
          if (typeof record.crc32 !== 'number') {
            record.crc32 = await computeFileCrc32(filePath);
          }
          const archiveName = deduplicateFilename(record.name, usedNames);
          const nameBuf = Buffer.from(archiveName, 'utf8');
          const dateObj = new Date(record.createdAt || Date.now());
          const localHeader = buildZipLocalHeader(nameBuf, stat.size, record.crc32, dateObj);
          entries.push({
            record,
            filePath,
            size: stat.size,
            crc32: record.crc32,
            nameBuf,
            dateObj,
            localHeader,
          });
        } catch {
          // skip missing file
        }
      }

      if (entries.length === 0) {
        sendJson(res, 404, { error: 'Stored files missing on disk' });
        return;
      }

      let offset = 0;
      const centralHeaders = [];
      for (const entry of entries) {
        const central = buildZipCentralHeader(
          entry.nameBuf,
          entry.size,
          entry.crc32,
          offset,
          entry.dateObj
        );
        centralHeaders.push(central);
        offset += entry.localHeader.length + entry.size;
      }
      const centralSize = centralHeaders.reduce((acc, b) => acc + b.length, 0);
      const endRecord = buildZipEndRecord(entries.length, centralSize, offset);
      const totalZipBytes = offset + centralSize + endRecord.length;

      const stamp = new Date().toISOString().slice(0, 10);
      const zipName = `lan-drop-${stamp}.zip`;
      res.writeHead(200, {
        'Content-Type': 'application/zip',
        'Content-Length': totalZipBytes,
        'Content-Disposition': `attachment; filename="${zipName}"`,
        'Cache-Control': 'no-store',
      });

      for (const entry of entries) {
        entry.record.downloads = (entry.record.downloads || 0) + 1;
      }
      logActivity('download', clientIp, `Downloaded ZIP archive (${entries.length} files)`);
      persistMetadata();
      broadcast('files', { files: publicFiles() });

      try {
        for (const entry of entries) {
          if (res.destroyed) return;
          res.write(entry.localHeader);
          await new Promise((resolve, reject) => {
            const rs = fs.createReadStream(entry.filePath, { highWaterMark: 1024 * 1024 });
            rs.on('error', reject);
            res.on('close', resolve);
            rs.on('end', resolve);
            rs.pipe(res, { end: false });
          });
        }
        if (!res.destroyed) {
          for (const ch of centralHeaders) res.write(ch);
          res.end(endRecord);
        }
      } catch {
        res.destroy();
      }
      return;
    }

    // Check resumable upload byte offset
    if (req.method === 'GET' && pathname === '/api/upload/status') {
      const uploadId = String(urlObj.searchParams.get('uploadId') || '').trim();
      if (!/^[a-zA-Z0-9_-]{8,80}$/.test(uploadId)) {
        sendJson(res, 400, { error: 'Invalid uploadId' });
        return;
      }
      const partPath = path.join(uploadDir, `resumable_${uploadId}.part`);
      try {
        const stat = await fsp.stat(partPath);
        sendJson(res, 200, { offset: stat.isFile() ? stat.size : 0 });
      } catch {
        sendJson(res, 200, { offset: 0 });
      }
      return;
    }

    // Raw streaming upload up to currentMaxBytes (supports single-stream and chunked resumable)
    if (req.method === 'POST' && pathname === '/api/upload') {
      if (readOnly && !isAdmin(req)) {
        sendJson(res, 403, { error: 'Uploads are paused by admin (Read-Only mode).' });
        req.resume();
        return;
      }
      req.setTimeout(0);
      res.setTimeout(0);

      const uploadIdHeader = req.headers['x-upload-id']
        ? String(req.headers['x-upload-id']).trim()
        : '';
      const isResumable = Boolean(uploadIdHeader);
      if (isResumable && !/^[a-zA-Z0-9_-]{8,80}$/.test(uploadIdHeader)) {
        sendJson(res, 400, { error: 'Invalid X-Upload-Id header' });
        req.resume();
        return;
      }

      const declaredLength = req.headers['content-length']
        ? Number(req.headers['content-length'])
        : null;

      if (declaredLength !== null && (!Number.isFinite(declaredLength) || declaredLength < 0)) {
        sendJson(res, 400, { error: 'Invalid Content-Length header' });
        return;
      }

      const totalSizeHeader = req.headers['x-total-size']
        ? Number(req.headers['x-total-size'])
        : declaredLength;
      const chunkOffset = isResumable ? Number(req.headers['x-chunk-offset'] || 0) : 0;

      if (isResumable && (!Number.isInteger(chunkOffset) || chunkOffset < 0 || !Number.isFinite(totalSizeHeader) || totalSizeHeader < 0)) {
        sendJson(res, 400, { error: 'Invalid X-Chunk-Offset or X-Total-Size header' });
        req.resume();
        return;
      }

      const checkSize = isResumable ? totalSizeHeader : declaredLength;
      if (checkSize !== null && checkSize > currentMaxBytes) {
        sendJson(res, 413, {
          error: `File exceeds maximum limit of ${currentMaxBytes} bytes.`,
          maxBytes: currentMaxBytes,
        });
        req.resume();
        return;
      }

      if (checkSize !== null && chunkOffset === 0) {
        const disk = await getDiskStats(uploadDir);
        if (disk.freeDiskBytes !== null && checkSize + 4 * 1024 * 1024 > disk.freeDiskBytes) {
          sendJson(res, 507, {
            error: 'Insufficient free disk space on host storage.',
            freeDiskBytes: disk.freeDiskBytes,
          });
          req.resume();
          return;
        }
      }

      const rawName = req.headers['x-file-name'] || urlObj.searchParams.get('name') || 'shared-file';
      const safeName = sanitizeFilename(rawName);
      const burnAfterDownload =
        req.headers['x-burn-after-read'] === '1' || urlObj.searchParams.get('burn') === '1';
      const expireMinRaw = Number(
        req.headers['x-expire-minutes'] || urlObj.searchParams.get('expireMin') || 0
      );
      const expiresAt =
        Number.isFinite(expireMinRaw) && expireMinRaw > 0
          ? new Date(Date.now() + Math.min(expireMinRaw, 10080) * 60 * 1000).toISOString()
          : null;
      const rawFilePass = req.headers['x-file-pass'] || urlObj.searchParams.get('filePass') || '';
      const passHash = rawFilePass
        ? crypto.createHash('sha256').update(String(rawFilePass)).digest('hex')
        : '';

      if (isResumable) {
        const partPath = path.join(uploadDir, `resumable_${uploadIdHeader}.part`);
        let existingSize = 0;
        try {
          const st = await fsp.stat(partPath);
          existingSize = st.isFile() ? st.size : 0;
        } catch {
          existingSize = 0;
        }

        if (chunkOffset > 0 && existingSize !== chunkOffset) {
          sendJson(res, 409, { error: 'Chunk offset mismatch', offset: existingSize });
          req.resume();
          return;
        }

        if (chunkOffset === 0) {
          resumableSessions.set(uploadIdHeader, { crc32: 0 });
        }

        const writeStream = fs.createWriteStream(partPath, {
          flags: chunkOffset === 0 ? 'w' : 'a',
          highWaterMark: 1024 * 1024,
        });

        let receivedBytes = 0;
        let finished = false;
        let aborted = false;
        const session = resumableSessions.get(uploadIdHeader);
        let chunkCrc = session ? session.crc32 : null;

        const failChunk = (statusCode, message, deletePart = false) => {
          if (finished || aborted) return;
          aborted = true;
          req.unpipe(writeStream);
          writeStream.destroy();
          if (deletePart) {
            resumableSessions.delete(uploadIdHeader);
            fsp.unlink(partPath).catch(() => {});
          } else {
            resumableSessions.delete(uploadIdHeader);
          }
          if (!res.headersSent) {
            sendJson(res, statusCode, { error: message, maxBytes: currentMaxBytes });
          }
        };

        req.on('aborted', () => failChunk(499, 'Chunk upload aborted', false));
        res.on('close', () => {
          if (!finished && !aborted) failChunk(499, 'Connection closed during chunk', false);
        });
        req.on('data', (chunk) => {
          if (aborted) return;
          receivedBytes += chunk.length;
          if (chunkOffset + receivedBytes > currentMaxBytes) {
            failChunk(413, `File exceeds maximum limit of ${currentMaxBytes} bytes.`, true);
            req.destroy();
            return;
          }
          if (chunkCrc !== null) chunkCrc = crc32Chunk(chunk, chunkCrc);
        });
        req.on('error', (err) => failChunk(400, `Upload stream error: ${err.message}`, false));
        writeStream.on('error', (err) => failChunk(500, `Disk write error: ${err.message}`, false));

        writeStream.on('finish', async () => {
          if (aborted) return;
          if (declaredLength !== null && receivedBytes !== declaredLength) {
            aborted = true;
            resumableSessions.delete(uploadIdHeader);
            await fsp.truncate(partPath, chunkOffset).catch(() => {});
            sendJson(res, 400, {
              error: `Incomplete chunk: expected ${declaredLength} bytes, got ${receivedBytes} bytes`,
            });
            return;
          }

          finished = true;
          const newOffset = chunkOffset + receivedBytes;
          if (chunkCrc !== null) {
            resumableSessions.set(uploadIdHeader, { crc32: chunkCrc });
          }

          if (newOffset < totalSizeHeader) {
            sendJson(res, 200, { partial: true, offset: newOffset, totalSize: totalSizeHeader });
            return;
          }

          resumableSessions.delete(uploadIdHeader);
          const id = crypto.randomUUID();
          const finalPath = path.join(uploadDir, `${id}.bin`);
          try {
            await fsp.rename(partPath, finalPath);
            const finalCrc = chunkCrc !== null ? chunkCrc : await computeFileCrc32(finalPath);
            const record = {
              id,
              name: safeName,
              size: newOffset,
              mime: getMimeType(safeName),
              createdAt: new Date().toISOString(),
              senderIp: clientIp,
              downloads: 0,
              burnAfterDownload,
              expiresAt,
              passHash,
              crc32: finalCrc,
            };
            files.unshift(record);
            await persistMetadata();
            scheduleNextExpirySweep();
            logActivity('upload', clientIp, `Uploaded ${safeName} (${newOffset} B)`);
            broadcast('files', { files: publicFiles() });
            if (typeof options.onUpload === 'function') {
              try {
                options.onUpload(publicFile(record));
              } catch {
                // ignore
              }
            }
            sendJson(res, 201, { file: publicFile(record) });
          } catch (err) {
            fsp.unlink(partPath).catch(() => {});
            sendJson(res, 500, { error: `Failed to finalize upload: ${err.message}` });
          }
        });

        req.pipe(writeStream);
        return;
      }

      const id = crypto.randomUUID();
      const partPath = path.join(uploadDir, `${id}.part`);
      const finalPath = path.join(uploadDir, `${id}.bin`);

      const writeStream = fs.createWriteStream(partPath, { highWaterMark: 1024 * 1024 });
      let receivedBytes = 0;
      let rollingCrc = 0;
      let finished = false;
      let aborted = false;

      const cleanupPart = () => {
        fsp.unlink(partPath).catch(() => {});
      };

      const failUpload = (statusCode, message) => {
        if (finished || aborted) return;
        aborted = true;
        req.unpipe(writeStream);
        writeStream.destroy();
        cleanupPart();
        if (!res.headersSent) {
          sendJson(res, statusCode, { error: message, maxBytes: currentMaxBytes });
        }
      };

      req.on('aborted', () => {
        failUpload(499, 'Upload aborted by client');
      });

      res.on('close', () => {
        if (!finished && !aborted) {
          failUpload(499, 'Connection closed before upload completed');
        }
      });

      req.on('data', (chunk) => {
        if (aborted) return;
        receivedBytes += chunk.length;
        if (receivedBytes > currentMaxBytes) {
          failUpload(413, `File exceeds maximum limit of ${currentMaxBytes} bytes.`);
          req.destroy();
          return;
        }
        rollingCrc = crc32Chunk(chunk, rollingCrc);
      });

      req.on('error', (err) => {
        failUpload(400, `Upload stream error: ${err.message}`);
      });

      writeStream.on('error', (err) => {
        failUpload(500, `Disk write error: ${err.message}`);
      });

      writeStream.on('finish', async () => {
        if (aborted) return;
        if (declaredLength !== null && receivedBytes !== declaredLength) {
          aborted = true;
          cleanupPart();
          sendJson(res, 400, {
            error: `Incomplete upload: expected ${declaredLength} bytes, got ${receivedBytes} bytes`,
          });
          return;
        }

        try {
          await fsp.rename(partPath, finalPath);
          finished = true;

          const record = {
            id,
            name: safeName,
            size: receivedBytes,
            mime: getMimeType(safeName),
            createdAt: new Date().toISOString(),
            senderIp: clientIp,
            downloads: 0,
            burnAfterDownload,
            expiresAt,
            passHash,
            crc32: rollingCrc,
          };
          files.unshift(record);
          await persistMetadata();
          scheduleNextExpirySweep();
          logActivity('upload', clientIp, `Uploaded ${safeName} (${receivedBytes} B)`);
          broadcast('files', { files: publicFiles() });
          if (typeof options.onUpload === 'function') {
            try {
              options.onUpload(publicFile(record));
            } catch {
              // ignore
            }
          }
          sendJson(res, 201, { file: publicFile(record) });
        } catch (err) {
          aborted = true;
          cleanupPart();
          sendJson(res, 500, { error: `Failed to finalize upload: ${err.message}` });
        }
      });

      req.pipe(writeStream);
      return;
    }

    // Verify per-file passcode without triggering download or burn
    const verifyMatch = pathname.match(/^\/api\/files\/([a-f0-9-]+)\/verify$/i);
    if (req.method === 'POST' && verifyMatch) {
      const retrySec = checkAuthRateLimit(clientIp);
      if (retrySec !== null) {
        sendJson(
          res,
          429,
          { ok: false, error: `Too many failed attempts. Try again in ${retrySec}s.` },
          { 'Retry-After': String(retrySec) }
        );
        return;
      }
      await sweepExpiredFiles();
      const id = verifyMatch[1];
      const record = files.find((f) => f.id === id);
      if (!record) {
        sendJson(res, 404, { error: 'File not found or expired' });
        return;
      }
      if (!record.passHash) {
        sendJson(res, 200, { ok: true });
        return;
      }
      try {
        const body = await readJsonBody(req);
        const candidatePass = String(body.pass || '');
        if (!verifyRecordPass(record, candidatePass)) {
          recordAuthFailure(clientIp);
          sendJson(res, 403, { ok: false, error: 'Incorrect file passcode' });
          return;
        }
        clearAuthFailures(clientIp);
        sendJson(res, 200, { ok: true });
      } catch (err) {
        sendJson(res, err.statusCode || 400, { error: err.message });
      }
      return;
    }

    // Download or preview file with HTTP Range support
    const downloadMatch = pathname.match(/^\/api\/files\/([a-f0-9-]+)\/download$/i);
    if ((req.method === 'GET' || req.method === 'HEAD') && downloadMatch) {
      await sweepExpiredFiles();
      req.setTimeout(0);
      res.setTimeout(0);

      const id = downloadMatch[1];
      const record = files.find((f) => f.id === id);
      if (!record) {
        sendJson(res, 404, { error: 'File not found' });
        return;
      }

      if (record.passHash) {
        const retrySec = checkAuthRateLimit(clientIp);
        if (retrySec !== null) {
          sendJson(
            res,
            429,
            { error: `Too many failed attempts. Try again in ${retrySec}s.` },
            { 'Retry-After': String(retrySec) }
          );
          return;
        }
        const candidatePass =
          req.headers['x-file-pass'] || urlObj.searchParams.get('pass') || '';
        if (!verifyRecordPass(record, candidatePass)) {
          if (candidatePass) recordAuthFailure(clientIp);
          const acceptsHtml = String(req.headers.accept || '').includes('text/html');
          if (acceptsHtml && req.method === 'GET') {
            const safeInline = urlObj.searchParams.get('inline') === '1' ? '<input type="hidden" name="inline" value="1">' : '';
            const pinParam = urlObj.searchParams.get('pin');
            const safePin = pinParam
              ? `<input type="hidden" name="pin" value="${String(pinParam).replace(/[<>&"]/g, '')}">`
              : '';
            const errMsg = candidatePass
              ? '<div style="font-size:13px;color:#b91c1c;font-weight:600">Incorrect passcode. Please try again.</div>'
              : '';
            const promptHtml = `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Password Required</title><style>body{font-family:system-ui,sans-serif;background:#f6f4ef;color:#161614;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px}form{background:#fff;border:1px solid #e0dbd0;border-radius:14px;padding:20px;max-width:360px;width:100%;display:flex;flex-direction:column;gap:10px}input{padding:9px 11px;border:1px solid #c8c1b4;border-radius:8px;font-size:15px}button{padding:10px;border:none;border-radius:8px;background:#ff4d00;color:#fff;font-weight:700;cursor:pointer}</style></head><body><form method="GET">${safeInline}${safePin}<strong>Password required</strong><div style="font-size:13px;color:#6c685f">Enter passcode to download ${record.name.replace(/[<>&"]/g, '')}</div>${errMsg}<input type="password" name="pass" placeholder="File passcode" required autofocus><button type="submit">Download</button></form></body></html>`;
            res.writeHead(403, { 'Content-Type': 'text/html; charset=utf-8' });
            res.end(promptHtml);
            return;
          }
          sendJson(res, 403, { error: 'File password required', filePasswordRequired: true });
          return;
        }
        clearAuthFailures(clientIp);
      }

      const inline = urlObj.searchParams.get('inline') === '1';
      if (record.burnAfterDownload && !inline && req.method === 'GET') {
        if (burningIds.has(record.id)) {
          sendJson(res, 409, { error: 'This one-time file is already being downloaded.' });
          return;
        }
      }

      const filePath = path.join(uploadDir, `${record.id}.bin`);
      let stat;
      try {
        stat = await fsp.stat(filePath);
      } catch {
        sendJson(res, 404, { error: 'Stored file missing on disk' });
        return;
      }

      const asciiFallback = record.name.replace(/[^\x20-\x7e]/g, '_').replace(/"/g, "'");
      const dispositionType = inline ? 'inline' : 'attachment';
      const contentDisposition = `${dispositionType}; filename="${asciiFallback}"; filename*=UTF-8''${encodeURIComponent(record.name)}`;

      const rangeParsed = parseRangeHeader(req.headers.range, stat.size);
      if (rangeParsed === 'invalid' || rangeParsed === 'unsatisfiable') {
        res.writeHead(416, {
          'Content-Range': `bytes */${stat.size}`,
        });
        res.end();
        return;
      }

      const isBurnDownload = record.burnAfterDownload && !inline && req.method === 'GET';
      if (isBurnDownload) {
        burningIds.add(record.id);
      }

      const finalizeBurnIfComplete = (completedAllBytes) => {
        if (!isBurnDownload) return;
        burningIds.delete(record.id);
        if (!completedAllBytes) return;
        const idx = files.findIndex((f) => f.id === record.id);
        if (idx !== -1) {
          files.splice(idx, 1);
          fsp.unlink(filePath).catch(() => {});
          logActivity('burn', clientIp, `Auto-deleted one-time file ${record.name}`);
          persistMetadata();
          broadcast('files', { files: publicFiles() });
        }
      };

      const shouldCountDownload =
        req.method === 'GET' && !inline && (!rangeParsed || rangeParsed.start === 0);

      if (rangeParsed) {
        const { start, end } = rangeParsed;
        const chunkLength = end - start + 1;
        const headers = {
          'Content-Type': record.mime || 'application/octet-stream',
          'Content-Length': chunkLength,
          'Content-Range': `bytes ${start}-${end}/${stat.size}`,
          'Content-Disposition': contentDisposition,
          'Cache-Control': 'no-store',
        };
        if (!record.burnAfterDownload || inline) {
          headers['Accept-Ranges'] = 'bytes';
        }
        res.writeHead(206, headers);
        if (req.method === 'HEAD') {
          res.end();
          return;
        }
        if (shouldCountDownload) {
          record.downloads = (record.downloads || 0) + 1;
          logActivity('download', clientIp, `Downloaded ${record.name}`);
          persistMetadata();
          broadcast('files', { files: publicFiles() });
        }
        const stream = fs.createReadStream(filePath, { start, end, highWaterMark: 1024 * 1024 });
        let streamEnded = false;
        stream.on('error', () => {
          finalizeBurnIfComplete(false);
          res.destroy();
        });
        stream.on('end', () => {
          streamEnded = true;
          finalizeBurnIfComplete(end === stat.size - 1);
        });
        res.on('close', () => {
          if (!streamEnded) finalizeBurnIfComplete(false);
        });
        stream.pipe(res);
        return;
      }

      const fullHeaders = {
        'Content-Type': record.mime || 'application/octet-stream',
        'Content-Length': stat.size,
        'Content-Disposition': contentDisposition,
        'Cache-Control': 'no-store',
      };
      if (!record.burnAfterDownload || inline) {
        fullHeaders['Accept-Ranges'] = 'bytes';
      }
      res.writeHead(200, fullHeaders);

      if (req.method === 'HEAD') {
        res.end();
        return;
      }

      if (shouldCountDownload) {
        record.downloads = (record.downloads || 0) + 1;
        logActivity('download', clientIp, `Downloaded ${record.name}`);
        persistMetadata();
        broadcast('files', { files: publicFiles() });
      }

      const stream = fs.createReadStream(filePath, { highWaterMark: 1024 * 1024 });
      let streamEnded = false;
      stream.on('error', () => {
        finalizeBurnIfComplete(false);
        res.destroy();
      });
      stream.on('end', () => {
        streamEnded = true;
        finalizeBurnIfComplete(true);
      });
      res.on('close', () => {
        if (!streamEnded) finalizeBurnIfComplete(false);
      });
      stream.pipe(res);
      return;
    }

    // Delete single file (respects readOnly and per-file passcode unless Admin)
    const deleteMatch = pathname.match(/^\/api\/files\/([a-f0-9-]+)$/i);
    if (req.method === 'DELETE' && deleteMatch) {
      if (readOnly && !isAdmin(req)) {
        sendJson(res, 403, { error: 'Deletions are paused by admin (Read-Only mode).' });
        return;
      }
      await sweepExpiredFiles();
      const id = deleteMatch[1];
      const idx = files.findIndex((f) => f.id === id);
      if (idx === -1) {
        sendJson(res, 404, { error: 'File not found' });
        return;
      }

      const target = files[idx];
      if (target.passHash && !isAdmin(req)) {
        const retrySec = checkAuthRateLimit(clientIp);
        if (retrySec !== null) {
          sendJson(
            res,
            429,
            { error: `Too many failed attempts. Try again in ${retrySec}s.` },
            { 'Retry-After': String(retrySec) }
          );
          return;
        }
        const candidatePass =
          req.headers['x-file-pass'] || urlObj.searchParams.get('pass') || '';
        if (!verifyRecordPass(target, candidatePass)) {
          if (candidatePass) recordAuthFailure(clientIp);
          sendJson(res, 403, {
            error: 'File passcode required to delete locked file',
            filePasswordRequired: true,
          });
          return;
        }
        clearAuthFailures(clientIp);
      }

      const [removed] = files.splice(idx, 1);
      burningIds.delete(removed.id);
      await fsp.unlink(path.join(uploadDir, `${removed.id}.bin`)).catch(() => {});
      await persistMetadata();
      logActivity('delete', clientIp, `Deleted ${removed.name}`);
      broadcast('files', { files: publicFiles() });
      sendJson(res, 200, { deleted: removed.id });
      return;
    }

    // Clear all files (respects readOnly; non-admin preserves passcode-locked files)
    if (req.method === 'DELETE' && pathname === '/api/files') {
      if (readOnly && !isAdmin(req)) {
        sendJson(res, 403, { error: 'Deletions are paused by admin (Read-Only mode).' });
        return;
      }
      const adminCaller = isAdmin(req);
      const toRemove = adminCaller ? files : files.filter((f) => !f.passHash);
      const toKeep = adminCaller ? [] : files.filter((f) => Boolean(f.passHash));
      files = toKeep;
      for (const item of toRemove) burningIds.delete(item.id);
      await Promise.all(
        toRemove.map((item) => fsp.unlink(path.join(uploadDir, `${item.id}.bin`)).catch(() => {}))
      );
      await persistMetadata();
      logActivity('purge', clientIp, `Cleared ${toRemove.length} file(s)`);
      broadcast('files', { files: publicFiles() });
      sendJson(res, 200, { cleared: toRemove.length, skippedLocked: toKeep.length });
      return;
    }

    // Shared clipboard / text snippets
    if (req.method === 'GET' && pathname === '/api/notes') {
      sendJson(res, 200, { notes });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/notes') {
      if (readOnly && !isAdmin(req)) {
        sendJson(res, 403, { error: 'Notes are paused by admin (Read-Only mode).' });
        return;
      }
      try {
        const body = await readJsonBody(req, MAX_NOTE_LENGTH + 4096);
        const text = typeof body.text === 'string' ? body.text.trim() : '';
        if (!text) {
          sendJson(res, 400, { error: 'Note text cannot be empty' });
          return;
        }
        if (text.length > MAX_NOTE_LENGTH) {
          sendJson(res, 413, { error: `Note exceeds ${MAX_NOTE_LENGTH} characters` });
          return;
        }
        const note = {
          id: crypto.randomUUID(),
          text,
          createdAt: new Date().toISOString(),
          senderIp: clientIp,
        };
        notes.unshift(note);
        if (notes.length > 50) notes.length = 50;
        await persistMetadata();
        logActivity('note', clientIp, 'Shared a text note');
        broadcast('notes', { notes });
        sendJson(res, 201, { note });
      } catch (err) {
        sendJson(res, err.statusCode || 400, { error: err.message });
      }
      return;
    }

    const noteDeleteMatch = pathname.match(/^\/api\/notes\/([a-f0-9-]+)$/i);
    if (req.method === 'DELETE' && noteDeleteMatch) {
      if (readOnly && !isAdmin(req)) {
        sendJson(res, 403, { error: 'Deletions are paused by admin (Read-Only mode).' });
        return;
      }
      const id = noteDeleteMatch[1];
      const idx = notes.findIndex((n) => n.id === id);
      if (idx === -1) {
        sendJson(res, 404, { error: 'Note not found' });
        return;
      }
      notes.splice(idx, 1);
      await persistMetadata();
      broadcast('notes', { notes });
      sendJson(res, 200, { deleted: id });
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      console.error('Unhandled request error:', err);
      if (!res.headersSent) {
        sendJson(res, 500, { error: 'Internal server error' });
      } else {
        res.destroy();
      }
    });
  });

  // Disable request timeout so 1 GB uploads/downloads over slower Wi-Fi never drop
  server.requestTimeout = 0;
  server.headersTimeout = 60000;
  server.keepAliveTimeout = 65000;

  async function start(port = options.port ?? 3000, host = options.host || '0.0.0.0') {
    await ensureStorage();

    return new Promise((resolve, reject) => {
      let attemptPort = port;
      const maxAttempts = port === 0 || options.strictPort ? 1 : 10;
      let attempts = 0;

      const tryListen = () => {
        attempts += 1;
        const onError = (err) => {
          if (err.code === 'EADDRINUSE' && attempts < maxAttempts) {
            attemptPort += 1;
            server.listen(attemptPort, host);
            return;
          }
          reject(err);
        };

        server.once('error', onError);
        server.listen(attemptPort, host, () => {
          server.removeListener('error', onError);
          const addr = server.address();
          resolve({
            port: addr.port,
            host: addr.address,
            urls: getLanUrls(addr.port),
          });
        });
      };

      tryListen();
    });
  }

  async function stop() {
    clearInterval(expiryTimer);
    if (nextExpiryTimeout) {
      clearTimeout(nextExpiryTimeout);
      nextExpiryTimeout = null;
    }
    for (const clientRes of sseClients.keys()) {
      try {
        clientRes.end();
      } catch {
        // ignore
      }
    }
    sseClients.clear();
    await metaWriteChain;
    return new Promise((resolve) => {
      server.close(() => resolve());
    });
  }

  return {
    server,
    start,
    stop,
    exportReadableFiles,
    importLocalFiles,
    getState: () => ({
      files: [...files],
      notes: [...notes],
      users: getConnectedUsers(),
      settings: {
        maxBytes: currentMaxBytes,
        readOnly,
        pin: currentPin,
        blockedIps: Array.from(blockedIps),
      },
    }),
  };
}

function parseCliArgs(argv) {
  const args = {
    port: process.env.PORT ? Number(process.env.PORT) : 3000,
    pin: process.env.LAN_PIN || '',
    uploadDir: process.env.UPLOAD_DIR || path.join(__dirname, 'uploads'),
    maxBytes: process.env.MAX_MB ? Number(process.env.MAX_MB) * 1024 * 1024 : undefined,
    strictPort: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if ((token === '--port' || token === '-p') && argv[i + 1]) {
      args.port = Number(argv[++i]);
      args.strictPort = true;
    } else if (token === '--pin' && argv[i + 1]) {
      args.pin = String(argv[++i]);
    } else if (token === '--dir' && argv[i + 1]) {
      args.uploadDir = path.resolve(argv[++i]);
    } else if (token === '--max-mb' && argv[i + 1]) {
      args.maxBytes = Number(argv[++i]) * 1024 * 1024;
    } else if (token === '--admin-user' && argv[i + 1]) {
      args.adminUser = String(argv[++i]);
    } else if (token === '--admin-pass' && argv[i + 1]) {
      args.adminPass = String(argv[++i]);
    }
  }
  return args;
}

if (require.main === module) {
  const config = parseCliArgs(process.argv.slice(2));
  const app = createLanServer(config);

  app
    .start(config.port)
    .then(({ port, urls }) => {
      const effectiveMax = app.getState().settings.maxBytes;
      const maxGb = (effectiveMax / (1024 * 1024 * 1024)).toFixed(2).replace(/\.00$/, '');
      const effectivePin = app.getState().settings.pin;
      console.log('');
      console.log('  ====================================================');
      console.log('   LAN DROP  //  Local Network File Share');
      console.log('  ====================================================');
      console.log(`   Local URL : http://localhost:${port}`);
      if (urls.length > 0) {
        urls.forEach((u, idx) => {
          const label = idx === 0 ? 'LAN URL   ' : 'Alt LAN   ';
          console.log(`   ${label}: ${u.url}  (${u.iface})`);
        });
      } else {
        console.log('   LAN URL   : No active Wi-Fi/Ethernet IPv4 detected');
      }
      console.log(`   Max File  : ${maxGb} GB (${effectiveMax.toLocaleString()} bytes)`);
      console.log(`   Storage   : ${config.uploadDir}`);
      console.log(`   PIN Lock  : ${effectivePin ? 'ENABLED' : 'OFF (use --pin 1234 to enable)'}`);
      console.log('  ----------------------------------------------------');
      console.log('   Open any LAN URL on your phone or another PC on the');
      console.log('   same Wi-Fi/router. Press Ctrl+C to stop.');
      console.log('  ====================================================');
      console.log('');
    })
    .catch((err) => {
      console.error('Failed to start LAN Drop server:', err.message);
      process.exit(1);
    });

  const shutdown = async () => {
    console.log('\nShutting down LAN Drop server...');
    await app.stop();
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = {
  createLanServer,
  sanitizeFilename,
  parseRangeHeader,
  getLanUrls,
  crc32Chunk,
  DEFAULT_MAX_BYTES,
};
