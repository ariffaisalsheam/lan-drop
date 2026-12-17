'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');

const {
  createLanServer,
  sanitizeFilename,
  parseRangeHeader,
  DEFAULT_MAX_BYTES,
} = require('./server');

async function makeTempDir() {
  return fs.mkdtemp(path.join(os.tmpdir(), 'lan-drop-test-'));
}

function httpRequest(port, reqPath, options = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: reqPath,
        method: options.method || 'GET',
        headers: options.headers || {},
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks),
          });
        });
      }
    );
    req.on('error', reject);
    if (options.body) req.write(options.body);
    req.end();
  });
}

test('sanitizeFilename strips traversal and illegal Windows characters', () => {
  assert.equal(sanitizeFilename('../../etc/passwd'), 'passwd');
  assert.equal(sanitizeFilename('C:\\Users\\test\\bad:name?.txt'), 'bad_name_.txt');
  assert.equal(sanitizeFilename('...hidden.zip'), 'hidden.zip');
  assert.equal(sanitizeFilename(encodeURIComponent('photo 2026 (1).png')), 'photo 2026 (1).png');
});

test('parseRangeHeader handles valid, suffix, and invalid ranges', () => {
  assert.deepEqual(parseRangeHeader('bytes=0-99', 1000), { start: 0, end: 99 });
  assert.deepEqual(parseRangeHeader('bytes=500-', 1000), { start: 500, end: 999 });
  assert.deepEqual(parseRangeHeader('bytes=-100', 1000), { start: 900, end: 999 });
  assert.equal(parseRangeHeader('bytes=1000-1005', 1000), 'unsatisfiable');
  assert.equal(parseRangeHeader('bytes=200-100', 1000), 'invalid');
});

test('serves index.html and reports 1 GB max limit in /api/info', async () => {
  const dir = await makeTempDir();
  const app = createLanServer({ uploadDir: dir });
  const { port } = await app.start(0, '127.0.0.1');

  try {
    const htmlRes = await httpRequest(port, '/');
    assert.equal(htmlRes.status, 200);
    assert.match(htmlRes.headers['content-type'], /text\/html/);
    assert.match(htmlRes.body.toString('utf8'), /LAN DROP/);

    const infoRes = await httpRequest(port, '/api/info');
    assert.equal(infoRes.status, 200);
    const info = JSON.parse(infoRes.body.toString('utf8'));
    assert.equal(info.maxBytes, DEFAULT_MAX_BYTES);
    assert.equal(info.maxBytes, 1024 * 1024 * 1024);
    assert.equal(info.pinRequired, false);
  } finally {
    await app.stop();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('streams upload, supports Range download, and deletes cleanly', async () => {
  const dir = await makeTempDir();
  const app = createLanServer({ uploadDir: dir });
  const { port } = await app.start(0, '127.0.0.1');

  try {
    const payload = crypto.randomBytes(256 * 1024); // 256 KB
    const upRes = await httpRequest(port, '/api/upload', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(payload.length),
        'X-File-Name': encodeURIComponent('../nested/report 2026.bin'),
      },
      body: payload,
    });

    assert.equal(upRes.status, 201);
    const { file } = JSON.parse(upRes.body.toString('utf8'));
    assert.equal(file.name, 'report 2026.bin');
    assert.equal(file.size, payload.length);
    assert.equal(file.downloads, 0);

    // HEAD and inline preview should not increment download count
    const headRes = await httpRequest(port, `/api/files/${file.id}/download`, { method: 'HEAD' });
    assert.equal(headRes.status, 200);
    const previewRes = await httpRequest(port, `/api/files/${file.id}/download?inline=1`);
    assert.equal(previewRes.status, 200);

    // Full download verification (increments count -> 1)
    const dlRes = await httpRequest(port, `/api/files/${file.id}/download`);
    assert.equal(dlRes.status, 200);
    assert.equal(dlRes.headers['accept-ranges'], 'bytes');
    assert.equal(Buffer.compare(dlRes.body, payload), 0);

    // Continuation Range request (bytes=100-199) should NOT increment again
    const rangeRes = await httpRequest(port, `/api/files/${file.id}/download`, {
      headers: { Range: 'bytes=100-199' },
    });
    assert.equal(rangeRes.status, 206);
    assert.equal(rangeRes.headers['content-range'], `bytes 100-199/${payload.length}`);
    assert.equal(Buffer.compare(rangeRes.body, payload.subarray(100, 200)), 0);

    // Initial Range request starting at byte 0 increments count -> 2
    const rangeStartRes = await httpRequest(port, `/api/files/${file.id}/download`, {
      headers: { Range: 'bytes=0-49' },
    });
    assert.equal(rangeStartRes.status, 206);

    const filesListRes = await httpRequest(port, '/api/files');
    const filesList = JSON.parse(filesListRes.body.toString('utf8')).files;
    assert.equal(filesList[0].downloads, 2);

    // Delete file and confirm 404 + clean disk
    const delRes = await httpRequest(port, `/api/files/${file.id}`, { method: 'DELETE' });
    assert.equal(delRes.status, 200);

    const afterDl = await httpRequest(port, `/api/files/${file.id}/download`);
    assert.equal(afterDl.status, 404);
  } finally {
    await app.stop();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('enforces maxBytes limit on both declared Content-Length and chunked streams without leaving .part files', async () => {
  const dir = await makeTempDir();
  const maxBytes = 64 * 1024; // 64 KB test cap
  const app = createLanServer({ uploadDir: dir, maxBytes });
  const { port } = await app.start(0, '127.0.0.1');

  try {
    // 1) Over-limit with Content-Length
    const overDeclared = Buffer.alloc(maxBytes + 1, 0x61);
    const res1 = await httpRequest(port, '/api/upload', {
      method: 'POST',
      headers: {
        'Content-Length': String(overDeclared.length),
        'X-File-Name': 'too-big.bin',
      },
      body: overDeclared,
    });
    assert.equal(res1.status, 413);

    // 2) Over-limit with Transfer-Encoding: chunked (no Content-Length)
    const chunkedStatus = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port,
          path: '/api/upload',
          method: 'POST',
          headers: { 'X-File-Name': 'chunked-too-big.bin' },
        },
        (res) => {
          res.resume();
          res.on('end', () => resolve(res.statusCode));
        }
      );
      req.on('error', () => resolve(413));
      req.write(Buffer.alloc(maxBytes, 0x62));
      req.write(Buffer.alloc(1024, 0x63));
      req.end();
    });
    assert.equal(chunkedStatus, 413);

    // Ensure no .part or .bin files remain
    await new Promise((r) => setTimeout(r, 50));
    const entries = await fs.readdir(dir);
    assert.deepEqual(
      entries.filter((e) => e.endsWith('.part') || e.endsWith('.bin')),
      []
    );
  } finally {
    await app.stop();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('aborted upload cleans up partial .part file on disk', async () => {
  const dir = await makeTempDir();
  const app = createLanServer({ uploadDir: dir });
  const { port } = await app.start(0, '127.0.0.1');

  try {
    await new Promise((resolve) => {
      const req = http.request({
        hostname: '127.0.0.1',
        port,
        path: '/api/upload',
        method: 'POST',
        headers: {
          'Content-Length': '1048576',
          'X-File-Name': 'aborted.bin',
        },
      });
      req.on('error', () => {});
      req.write(Buffer.alloc(8192, 0x55));
      setTimeout(() => {
        req.destroy();
        setTimeout(resolve, 100);
      }, 40);
    });

    const entries = await fs.readdir(dir);
    assert.deepEqual(
      entries.filter((e) => e.endsWith('.part') || e.endsWith('.bin')),
      []
    );
  } finally {
    await app.stop();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('PIN lock protects API routes and notes CRUD works', async () => {
  const dir = await makeTempDir();
  const app = createLanServer({ uploadDir: dir, pin: '4829' });
  const { port } = await app.start(0, '127.0.0.1');

  try {
    const unauth = await httpRequest(port, '/api/files');
    assert.equal(unauth.status, 401);

    const wrongPin = await httpRequest(port, '/api/auth', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin: '0000' }),
    });
    assert.equal(wrongPin.status, 401);

    const noteCreate = await httpRequest(port, '/api/notes', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Pin': '4829',
      },
      body: JSON.stringify({ text: 'http://192.168.1.10:3000' }),
    });
    assert.equal(noteCreate.status, 201);
    const { note } = JSON.parse(noteCreate.body.toString('utf8'));

    const notesList = await httpRequest(port, '/api/notes', {
      headers: { 'X-Pin': '4829' },
    });
    assert.equal(notesList.status, 200);
    assert.equal(JSON.parse(notesList.body.toString('utf8')).notes.length, 1);

    const noteDel = await httpRequest(port, `/api/notes/${note.id}`, {
      method: 'DELETE',
      headers: { 'X-Pin': '4829' },
    });
    assert.equal(noteDel.status, 200);
  } finally {
    await app.stop();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('embedded QRCode generator in index.html produces valid matrix with finder patterns', async () => {
  const html = await fs.readFile(path.join(__dirname, 'index.html'), 'utf8');
  const startMarker = 'const QRCode = (function () {';
  const endMarker = 'return { toSvg, buildMatrix };\n      })();';
  const startIdx = html.indexOf(startMarker);
  const endIdx = html.indexOf(endMarker, startIdx);
  assert.ok(startIdx !== -1 && endIdx !== -1, 'QRCode module not found in index.html');

  const qrSource = html.slice(startIdx, endIdx + endMarker.length);
  const factory = new Function(`${qrSource} return QRCode;`);
  const QRCode = factory();
  const matrix = QRCode.buildMatrix('http://192.168.1.42:3000');
  assert.ok(Array.isArray(matrix) && matrix.length >= 21);
  const svg = QRCode.toSvg('http://192.168.1.42:3000');
  assert.match(svg, /^<svg /);
  assert.match(svg, /<path d="/);
  // Check top-left 7x7 finder outer border corners are dark (1)
  assert.equal(matrix[0][0], 1);
  assert.equal(matrix[0][6], 1);
  assert.equal(matrix[6][0], 1);
  assert.equal(matrix[6][6], 1);
  assert.equal(matrix[3][3], 1);
  assert.equal(matrix[1][1], 0);

  // Check dark module and that both format info strips match a valid EC-M ISO 18004 format word
  const n = matrix.length;
  assert.equal(matrix[n - 8][8], 1);
  let fmtTopLeft = 0;
  for (let i = 0; i < 15; i++) {
    const bit =
      i < 6 ? matrix[i][8] :
      i === 6 ? matrix[7][8] :
      i === 7 ? matrix[8][8] :
      i === 8 ? matrix[8][7] :
      matrix[8][14 - i];
    fmtTopLeft |= bit << i;
  }
  let fmtSplit = 0;
  for (let i = 0; i < 15; i++) {
    const bit = i < 8 ? matrix[8][n - 1 - i] : matrix[n - 15 + i][8];
    fmtSplit |= bit << i;
  }
  assert.equal(fmtTopLeft, fmtSplit);
  const VALID_EC_M_FORMATS = new Set([
    0b101010000010010, // mask 0
    0b101000100100101, // mask 1
    0b101111001111100, // mask 2
    0b101101101001011, // mask 3
    0b100010111111001, // mask 4
    0b100000011001110, // mask 5
    0b100111110010111, // mask 6
    0b100101010100000, // mask 7
  ]);
  assert.ok(VALID_EC_M_FORMATS.has(fmtTopLeft), `Unexpected format bits: ${fmtTopLeft.toString(2)}`);
});

test('tracks connected SSE users in real time and removes them on disconnect', async () => {
  const dir = await makeTempDir();
  const app = createLanServer({ uploadDir: dir });
  const { port } = await app.start(0, '127.0.0.1');

  function openSse(query, userAgent) {
    return new Promise((resolve, reject) => {
      const req = http.get(
        {
          hostname: '127.0.0.1',
          port,
          path: `/api/events${query}`,
          headers: { 'User-Agent': userAgent },
        },
        (res) => {
          let buf = '';
          res.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (buf.includes('event: sync')) {
              resolve({ req, res });
            }
          });
        }
      );
      req.on('error', reject);
    });
  }

  let c1;
  let c2;
  try {
    c1 = await openSse('', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0');
    c2 = await openSse(
      '?name=AFS%20Phone',
      'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/130.0.0.0'
    );

    const listRes = await httpRequest(port, '/api/users');
    assert.equal(listRes.status, 200);
    const { users } = JSON.parse(listRes.body.toString('utf8'));
    assert.equal(users.length, 2);
    assert.ok(users.some((u) => u.device === 'Windows · Chrome' && u.name === ''));
    assert.ok(users.some((u) => u.device === 'Android · Chrome' && u.name === 'AFS Phone'));

    // Disconnect c1 and verify count drops to 1
    c1.req.destroy();
    await new Promise((r) => setTimeout(r, 60));

    const afterRes = await httpRequest(port, '/api/users');
    const afterData = JSON.parse(afterRes.body.toString('utf8'));
    assert.equal(afterData.users.length, 1);
    assert.equal(afterData.users[0].name, 'AFS Phone');
  } finally {
    if (c1) c1.req.destroy();
    if (c2) c2.req.destroy();
    await app.stop();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('admin login, read-only mode, IP block/unblock, and burn-after-download work', async () => {
  const dir = await makeTempDir();
  const app = createLanServer({ uploadDir: dir });
  const { port } = await app.start(0, '127.0.0.1');

  try {
    // Unauthorized admin state
    const noAuth = await httpRequest(port, '/api/admin/state');
    assert.equal(noAuth.status, 401);

    // Wrong credentials
    const badLogin = await httpRequest(port, '/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'wrong' }),
    });
    assert.equal(badLogin.status, 401);

    // Valid credentials (admin / 007sheam)
    const goodLogin = await httpRequest(port, '/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: '007sheam' }),
    });
    assert.equal(goodLogin.status, 200);
    const { token } = JSON.parse(goodLogin.body.toString('utf8'));
    assert.ok(token);

    // Enable Read-Only mode
    const roRes = await httpRequest(port, '/api/admin/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Token': token },
      body: JSON.stringify({ readOnly: true }),
    });
    assert.equal(roRes.status, 200);

    const blockedUpload = await httpRequest(port, '/api/upload', {
      method: 'POST',
      headers: { 'Content-Length': '5', 'X-File-Name': 'ro.txt' },
      body: Buffer.from('hello'),
    });
    assert.equal(blockedUpload.status, 403);

    // Disable Read-Only mode
    await httpRequest(port, '/api/admin/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Token': token },
      body: JSON.stringify({ readOnly: false }),
    });

    // Burn-after-download file
    const burnUp = await httpRequest(port, '/api/upload', {
      method: 'POST',
      headers: {
        'Content-Length': '9',
        'X-File-Name': 'secret.txt',
        'X-Burn-After-Read': '1',
      },
      body: Buffer.from('topsecret'),
    });
    assert.equal(burnUp.status, 201);
    const burnFile = JSON.parse(burnUp.body.toString('utf8')).file;
    assert.equal(burnFile.burnAfterDownload, true);

    const dl1 = await httpRequest(port, `/api/files/${burnFile.id}/download`);
    assert.equal(dl1.status, 200);
    assert.equal(dl1.body.toString('utf8'), 'topsecret');

    await new Promise((r) => setTimeout(r, 50));
    const dl2 = await httpRequest(port, `/api/files/${burnFile.id}/download`);
    assert.equal(dl2.status, 404);

    // Block and unblock 127.0.0.1
    const blockRes = await httpRequest(port, '/api/admin/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Token': token },
      body: JSON.stringify({ ip: '127.0.0.1', action: 'block' }),
    });
    assert.equal(blockRes.status, 200);

    const guestBlocked = await httpRequest(port, '/api/files');
    assert.equal(guestBlocked.status, 403);

    await httpRequest(port, '/api/admin/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Token': token },
      body: JSON.stringify({ ip: '127.0.0.1', action: 'unblock' }),
    });
    const guestOk = await httpRequest(port, '/api/files');
    assert.equal(guestOk.status, 200);
  } finally {
    await app.stop();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('per-file password protection and auto-expiry work cleanly', async () => {
  const dir = await makeTempDir();
  const app = createLanServer({ uploadDir: dir });
  const { port } = await app.start(0, '127.0.0.1');

  try {
    // Upload password-protected file with short expiry
    const up = await httpRequest(port, '/api/upload', {
      method: 'POST',
      headers: {
        'Content-Length': '6',
        'X-File-Name': 'locked.txt',
        'X-File-Pass': 'lan123',
        'X-Expire-Minutes': '0.001', // ~60ms
      },
      body: Buffer.from('secret'),
    });
    assert.equal(up.status, 201);
    const { file } = JSON.parse(up.body.toString('utf8'));
    assert.equal(file.hasPassword, true);
    assert.equal(file.passHash, undefined);
    assert.ok(file.expiresAt);

    // Download without password -> 403
    const noPass = await httpRequest(port, `/api/files/${file.id}/download`);
    assert.equal(noPass.status, 403);

    // HTML browser prompt includes form and error message on wrong pass
    const htmlPrompt = await httpRequest(port, `/api/files/${file.id}/download?inline=1&pass=wrong`, {
      headers: { Accept: 'text/html' },
    });
    assert.equal(htmlPrompt.status, 403);
    const promptBody = htmlPrompt.body.toString('utf8');
    assert.match(promptBody, /Incorrect passcode/);
    assert.match(promptBody, /name="inline" value="1"/);

    // Verify passcode endpoint checks password without downloading
    const verifyBad = await httpRequest(port, `/api/files/${file.id}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pass: 'wrong' }),
    });
    assert.equal(verifyBad.status, 403);

    const verifyGood = await httpRequest(port, `/api/files/${file.id}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pass: 'lan123' }),
    });
    assert.equal(verifyGood.status, 200);

    // Download with ?pass= -> 200
    const withPass = await httpRequest(port, `/api/files/${file.id}/download?pass=lan123`);
    assert.equal(withPass.status, 200);
    assert.equal(withPass.body.toString('utf8'), 'secret');

    // Wait for scheduled expiry (~110ms) and verify automatic background sweep (without polling)
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(app.getState().files.length, 0);

    const afterExpire = await httpRequest(port, `/api/files/${file.id}/download?pass=lan123`);
    assert.equal(afterExpire.status, 404);

    const verifyAfterExpire = await httpRequest(port, `/api/files/${file.id}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pass: 'lan123' }),
    });
    assert.equal(verifyAfterExpire.status, 404);
  } finally {
    await app.stop();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('index.html script parses cleanly with zero syntax errors', async () => {
  const html = await fs.readFile(path.join(__dirname, 'index.html'), 'utf8');
  const m = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(m, 'Main script tag not found in index.html');
  assert.doesNotThrow(() => new Function(m[1]));
  assert.match(html, /id="themeBtn"/);
  assert.match(html, /id="zipDownloadBtn"/);
  assert.match(html, /id="pickFolderBtn"/);
  assert.match(html, /id="beamModal"/);
});

test('locked file deletion protection, readOnly deletion block, and burn range protection work', async () => {
  const dir = await makeTempDir();
  const app = createLanServer({ uploadDir: dir });
  const { port } = await app.start(0, '127.0.0.1');

  try {
    const loginRes = await httpRequest(port, '/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: '007sheam' }),
    });
    const { token } = JSON.parse(loginRes.body.toString('utf8'));

    // Upload one unlocked and one locked file
    const upUnlocked = await httpRequest(port, '/api/upload', {
      method: 'POST',
      headers: { 'Content-Length': '4', 'X-File-Name': 'open.txt' },
      body: Buffer.from('open'),
    });
    assert.equal(upUnlocked.status, 201);

    const upLocked = await httpRequest(port, '/api/upload', {
      method: 'POST',
      headers: {
        'Content-Length': '4',
        'X-File-Name': 'lock.txt',
        'X-File-Pass': 'p@ss',
      },
      body: Buffer.from('lock'),
    });
    assert.equal(upLocked.status, 201);
    const lockedId = JSON.parse(upLocked.body.toString('utf8')).file.id;

    // Guest cannot delete locked file without passcode
    const badDel = await httpRequest(port, `/api/files/${lockedId}`, { method: 'DELETE' });
    assert.equal(badDel.status, 403);

    // Guest Clear All removes unlocked file but preserves locked file
    const clearRes = await httpRequest(port, '/api/files', { method: 'DELETE' });
    assert.equal(clearRes.status, 200);
    const clearData = JSON.parse(clearRes.body.toString('utf8'));
    assert.equal(clearData.cleared, 1);
    assert.equal(clearData.skippedLocked, 1);
    assert.equal(app.getState().files.length, 1);

    // Read-Only blocks guest deletion, even with passcode
    await httpRequest(port, '/api/admin/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Token': token },
      body: JSON.stringify({ readOnly: true }),
    });
    const roDel = await httpRequest(port, `/api/files/${lockedId}`, {
      method: 'DELETE',
      headers: { 'X-File-Pass': 'p@ss' },
    });
    assert.equal(roDel.status, 403);

    // Admin can delete locked file even in Read-Only mode
    const adminDel = await httpRequest(port, `/api/files/${lockedId}`, {
      method: 'DELETE',
      headers: { 'X-Admin-Token': token },
    });
    assert.equal(adminDel.status, 200);

    // Disable readOnly and verify burn-after-download with Range requests
    await httpRequest(port, '/api/admin/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Token': token },
      body: JSON.stringify({ readOnly: false }),
    });
    const burnUp = await httpRequest(port, '/api/upload', {
      method: 'POST',
      headers: {
        'Content-Length': '10',
        'X-File-Name': 'burn-range.txt',
        'X-Burn-After-Read': '1',
      },
      body: Buffer.from('0123456789'),
    });
    const burnId = JSON.parse(burnUp.body.toString('utf8')).file.id;

    // Partial range not reaching EOF keeps file alive
    const part1 = await httpRequest(port, `/api/files/${burnId}/download`, {
      headers: { Range: 'bytes=0-4' },
    });
    assert.equal(part1.status, 206);
    assert.equal(part1.body.toString('utf8'), '01234');
    assert.equal(app.getState().files.length, 1);

    // Range reaching EOF (byte 9) burns the file
    const part2 = await httpRequest(port, `/api/files/${burnId}/download`, {
      headers: { Range: 'bytes=5-9' },
    });
    assert.equal(part2.status, 206);
    assert.equal(part2.body.toString('utf8'), '56789');
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(app.getState().files.length, 0);
  } finally {
    await app.stop();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('persists admin settings/blocked IPs across restart, enforces rate limiting, and challenges SSE on live PIN enable', async () => {
  const dir = await makeTempDir();
  const app1 = createLanServer({ uploadDir: dir, maxAuthFailures: 3, authBlockMs: 2000 });
  const { port: port1 } = await app1.start(0, '127.0.0.1');

  let sseReq;
  try {
    const loginRes = await httpRequest(port1, '/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: '007sheam' }),
    });
    const { token } = JSON.parse(loginRes.body.toString('utf8'));

    // Open SSE stream before PIN is enabled
    let sseBuf = '';
    await new Promise((resolve, reject) => {
      sseReq = http.get(
        { hostname: '127.0.0.1', port: port1, path: '/api/events' },
        (res) => {
          res.on('data', (chunk) => {
            sseBuf += chunk.toString('utf8');
            if (sseBuf.includes('event: sync')) resolve();
          });
        }
      );
      sseReq.on('error', reject);
    });

    // Enable PIN + readOnly + block an IP
    await httpRequest(port1, '/api/admin/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Token': token },
      body: JSON.stringify({ readOnly: true, pin: '7788', maxBytes: 100 * 1024 * 1024 }),
    });
    await httpRequest(port1, '/api/admin/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Token': token },
      body: JSON.stringify({ ip: '10.0.0.99', action: 'block' }),
    });

    await new Promise((r) => setTimeout(r, 60));
    assert.match(sseBuf, /event: pin_required/);
    sseReq.destroy();

    await app1.stop();

    // Restart server on same uploadDir and verify settings persisted
    const app2 = createLanServer({ uploadDir: dir, maxAuthFailures: 3, authBlockMs: 2000 });
    const { port: port2 } = await app2.start(0, '127.0.0.1');
    try {
      const state2 = app2.getState().settings;
      assert.equal(state2.readOnly, true);
      assert.equal(state2.pin, '7788');
      assert.equal(state2.maxBytes, 100 * 1024 * 1024);
      assert.deepEqual(state2.blockedIps, ['10.0.0.99']);

      // Auth rate limiting triggers 429 after 3 wrong attempts
      for (let i = 0; i < 3; i++) {
        const failRes = await httpRequest(port2, '/api/auth', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ pin: '0000' }),
        });
        assert.equal(failRes.status, 401);
      }
      const rateLimited = await httpRequest(port2, '/api/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pin: '7788' }),
      });
      assert.equal(rateLimited.status, 429);
    } finally {
      await app2.stop();
    }
  } finally {
    if (sseReq) sseReq.destroy();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('supports resumable chunked uploads, streaming multi-file ZIP, targeted beam, and local import/export', async () => {
  const dir = await makeTempDir();
  const exportDir = await makeTempDir();
  const localSrcDir = await makeTempDir();
  const app = createLanServer({ uploadDir: dir });
  const { port } = await app.start(0, '127.0.0.1');

  let peer1;
  let peer2;
  try {
    // 1) Resumable chunked upload in 2 chunks
    const fullPayload = Buffer.from('HelloResumableWorld!');
    const uploadId = 'test_resume_upload_001';

    const st0 = await httpRequest(port, `/api/upload/status?uploadId=${uploadId}`);
    assert.equal(JSON.parse(st0.body.toString('utf8')).offset, 0);

    const c1 = await httpRequest(port, '/api/upload', {
      method: 'POST',
      headers: {
        'Content-Length': '5',
        'X-File-Name': 'chunked.txt',
        'X-Upload-Id': uploadId,
        'X-Chunk-Offset': '0',
        'X-Total-Size': String(fullPayload.length),
      },
      body: fullPayload.subarray(0, 5),
    });
    assert.equal(c1.status, 200);
    assert.equal(JSON.parse(c1.body.toString('utf8')).offset, 5);

    // Mismatched offset returns 409 with actual server offset
    const mismatch = await httpRequest(port, '/api/upload', {
      method: 'POST',
      headers: {
        'Content-Length': '5',
        'X-File-Name': 'chunked.txt',
        'X-Upload-Id': uploadId,
        'X-Chunk-Offset': '10',
        'X-Total-Size': String(fullPayload.length),
      },
      body: fullPayload.subarray(10, 15),
    });
    assert.equal(mismatch.status, 409);
    assert.equal(JSON.parse(mismatch.body.toString('utf8')).offset, 5);

    const c2 = await httpRequest(port, '/api/upload', {
      method: 'POST',
      headers: {
        'Content-Length': String(fullPayload.length - 5),
        'X-File-Name': 'chunked.txt',
        'X-Upload-Id': uploadId,
        'X-Chunk-Offset': '5',
        'X-Total-Size': String(fullPayload.length),
      },
      body: fullPayload.subarray(5),
    });
    assert.equal(c2.status, 201);
    const chunkedFile = JSON.parse(c2.body.toString('utf8')).file;
    assert.equal(chunkedFile.size, fullPayload.length);

    // Verify downloaded file matches
    const dlChunked = await httpRequest(port, `/api/files/${chunkedFile.id}/download`);
    assert.equal(dlChunked.body.toString('utf8'), fullPayload.toString('utf8'));

    // 2) Import a local file + upload a duplicate name + locked file, then stream ZIP
    const localSample = path.join(localSrcDir, 'chunked.txt');
    await fs.writeFile(localSample, 'DuplicateNameContent');
    const imported = await app.importLocalFiles([localSample]);
    assert.equal(imported.length, 1);

    await httpRequest(port, '/api/upload', {
      method: 'POST',
      headers: { 'Content-Length': '6', 'X-File-Name': 'secret.txt', 'X-File-Pass': 'abc' },
      body: Buffer.from('hidden'),
    });

    const zipRes = await httpRequest(port, '/api/files/zip');
    assert.equal(zipRes.status, 200);
    assert.equal(zipRes.headers['content-type'], 'application/zip');
    const zipBuf = zipRes.body;
    // PKZIP local file header (PK\x03\x04) & end of central directory (PK\x05\x06)
    assert.equal(zipBuf.readUInt32LE(0), 0x04034b50);
    assert.equal(zipBuf.readUInt32LE(zipBuf.length - 22), 0x06054b50);
    assert.equal(zipBuf.readUInt16LE(zipBuf.length - 12), 2); // 2 unlocked files (locked excluded)
    assert.ok(zipBuf.includes(Buffer.from('chunked.txt')));
    assert.ok(zipBuf.includes(Buffer.from('chunked (2).txt')));
    assert.ok(!zipBuf.includes(Buffer.from('secret.txt')));

    // 3) Export readable files to destination folder
    const exp = await app.exportReadableFiles(exportDir);
    assert.equal(exp.exportedCount, 2);
    const exportedEntries = await fs.readdir(exportDir);
    assert.ok(exportedEntries.includes('chunked.txt'));
    assert.ok(exportedEntries.includes('chunked (2).txt'));

    // 4) Targeted Beam over SSE
    function connectPeer(name) {
      return new Promise((resolve, reject) => {
        let buf = '';
        let selfId = '';
        const req = http.get(
          { hostname: '127.0.0.1', port, path: `/api/events?name=${encodeURIComponent(name)}` },
          (res) => {
            const stateObj = { req, res, beams: [] };
            res.on('data', (chunk) => {
              buf += chunk.toString('utf8');
              if (!selfId && buf.includes('event: sync')) {
                const match = buf.match(/event: sync\ndata: (.*)\n/);
                if (match) {
                  selfId = JSON.parse(match[1]).selfId;
                  stateObj.selfId = selfId;
                  resolve(stateObj);
                }
              }
              const beamMatch = buf.match(/event: beam\ndata: (.*)\n/);
              if (beamMatch) {
                stateObj.beams.push(JSON.parse(beamMatch[1]));
              }
            });
          }
        );
        req.on('error', reject);
      });
    }

    peer1 = await connectPeer('Laptop');
    peer2 = await connectPeer('Phone');

    const beamRes = await httpRequest(port, '/api/beam', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        targetUserId: peer2.selfId,
        fileId: chunkedFile.id,
        message: 'Check this file',
        senderName: 'Laptop',
      }),
    });
    assert.equal(beamRes.status, 200);
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(peer2.beams.length, 1);
    assert.equal(peer2.beams[0].file.id, chunkedFile.id);
    assert.equal(peer2.beams[0].message, 'Check this file');
    assert.equal(peer1.beams.length, 0);
  } finally {
    if (peer1) peer1.req.destroy();
    if (peer2) peer2.req.destroy();
    await app.stop();
    await fs.rm(dir, { recursive: true, force: true });
    await fs.rm(exportDir, { recursive: true, force: true });
    await fs.rm(localSrcDir, { recursive: true, force: true });
  }
});
