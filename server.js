'use strict';
// Repo-Scanner – local web app. Listens on 127.0.0.1 only; no cloud, no telemetry.
const http = require('http');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const { loadSettings, saveSettings } = require('./src/settings');
const { CATEGORIES } = require('./src/rules');
const ai = require('./src/ai');
const { Scan, removeDir, CLONE_DIR } = require('./src/scan');
const { buildMarkdown, summaryText } = require('./src/report');
const pkg = require('./package.json');

const HOST = '127.0.0.1';
const PORT = Number(process.env.REPO_SCANNER_PORT) || 41821;
const PUBLIC = path.join(__dirname, 'public');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2' };
const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'";

const scans = new Map();
let active = null;

function send(res, code, body, type = 'application/json; charset=utf-8', extra = {}) {
  res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'content-security-policy': CSP, 'referrer-policy': 'no-referrer', ...extra });
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}

function readJSON(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', c => { size += c.length; if (size > 1e6) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}

// Block DNS rebinding and cross-site requests from other web pages.
function trusted(req) {
  const host = String(req.headers.host || '').toLowerCase();
  if (host !== `127.0.0.1:${PORT}` && host !== `localhost:${PORT}`) return false;
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    const origin = req.headers.origin;
    if (origin && origin !== `http://127.0.0.1:${PORT}` && origin !== `http://localhost:${PORT}`) return false;
    if (!/^application\/json/i.test(String(req.headers['content-type'] || ''))) return false;
  }
  return true;
}

function publicScan(s) {
  return { ...s.state, summary: summaryText(s.state) };
}

function pickFolder() {
  if (process.platform !== 'win32') return Promise.resolve({ path: null, error: 'Folder picker is only available on Windows – paste the path instead.' });
  const ps = [
    '[Console]::OutputEncoding=[Text.Encoding]::UTF8',
    'Add-Type -AssemblyName System.Windows.Forms',
    '$f = New-Object System.Windows.Forms.Form -Property @{TopMost=$true; ShowInTaskbar=$false; WindowState="Minimized"}',
    '$d = New-Object System.Windows.Forms.FolderBrowserDialog',
    '$d.Description = "Choose the project folder to scan"',
    '$d.UseDescriptionForTitle = $true',
    'if ($d.ShowDialog($f) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($d.SelectedPath) }',
  ].join('; ');
  return new Promise((resolve) => {
    const p = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-STA', '-Command', ps], { windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] });
    let out = '';
    p.stdout.on('data', d => { out += d; });
    p.on('error', () => resolve({ path: null, error: 'Could not open the folder picker.' }));
    p.on('close', () => resolve({ path: out.trim() || null }));
  });
}

async function api(req, res, url) {
  const p = url.pathname;
  if (p === '/api/state' && req.method === 'GET') {
    return send(res, 200, { version: pkg.version, categories: CATEGORIES, settings: loadSettings(), scan: active ? publicScan(active) : null, platform: process.platform });
  }
  if (p === '/api/settings' && req.method === 'PUT') {
    return send(res, 200, { settings: saveSettings(await readJSON(req)) });
  }
  if (p === '/api/ai' && req.method === 'GET') {
    const st = loadSettings();
    const { running, models } = await ai.listModels();
    const vram = running ? await ai.gpuMemoryBytes() : 0;
    return send(res, 200, { running, models, model: running ? (ai.pickModel(models, st.model, vram) || (models[0] && models[0].name) || '') : '' });
  }
  if (p === '/api/pick-folder' && req.method === 'POST') {
    return send(res, 200, await pickFolder());
  }
  if (p === '/api/scan' && req.method === 'POST') {
    if (active && active.state.status === 'running') return send(res, 409, { error: 'A scan is already running.' });
    const body = await readJSON(req);
    const target = String(body.target || '').trim().slice(0, 2000);
    const patch = { history: !!body.history, ai: !!body.ai };
    if (typeof body.model === 'string') patch.model = body.model;
    const cur = loadSettings();
    patch.recentTargets = [target, ...cur.recentTargets.filter(t => t !== target)].slice(0, 8);
    const settings = saveSettings(patch);
    const scan = new Scan({ target, history: settings.history, ai: settings.ai, model: settings.model }, settings);
    scans.set(scan.id, scan);
    active = scan;
    for (const [id, s] of scans) if (scans.size > 10 && s !== active && s.state.status !== 'running') scans.delete(id);
    scan.run();
    return send(res, 200, { id: scan.id });
  }
  const m = p.match(/^\/api\/scan\/([a-f0-9]{16})(\/events|\/cancel|\/report\.md)?$/);
  if (m) {
    const scan = scans.get(m[1]);
    if (!scan) return send(res, 404, { error: 'Unknown scan.' });
    if (!m[2] && req.method === 'GET') return send(res, 200, publicScan(scan));
    if (m[2] === '/cancel' && req.method === 'POST') { scan.cancel(); return send(res, 200, { ok: true }); }
    if (m[2] === '/report.md' && req.method === 'GET') {
      const name = (scan.state.name || 'scan').replace(/[^\w.-]+/g, '-').slice(0, 60);
      return send(res, 200, buildMarkdown(scan.state), 'text/markdown; charset=utf-8', { 'content-disposition': `attachment; filename="repo-scan-${name}.md"` });
    }
    if (m[2] === '/events' && req.method === 'GET') return events(req, res, scan);
  }
  return send(res, 404, { error: 'Not found' });
}

function events(req, res, scan) {
  res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive', 'x-accel-buffering': 'no' });
  const write = (event, data) => res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  write('snapshot', publicScan(scan));
  if (scan.state.status !== 'running') { write('done', publicScan(scan)); return res.end(); }
  const onProgress = (p) => write('progress', p);
  const onFinding = (f) => write('finding', f);
  const onRefresh = () => write('snapshot', publicScan(scan));
  const onDone = () => { write('done', publicScan(scan)); cleanup(); res.end(); };
  const ping = setInterval(() => res.write(': ping\n\n'), 15000);
  function cleanup() {
    clearInterval(ping);
    scan.off('progress', onProgress); scan.off('finding', onFinding); scan.off('refresh', onRefresh); scan.off('done', onDone);
  }
  scan.on('progress', onProgress); scan.on('finding', onFinding); scan.on('refresh', onRefresh); scan.on('done', onDone);
  req.on('close', cleanup);
}

function serveStatic(req, res, url) {
  let rel = decodeURIComponent(url.pathname);
  if (rel === '/') rel = '/index.html';
  const file = path.normalize(path.join(PUBLIC, rel));
  if (!file.startsWith(PUBLIC + path.sep)) return send(res, 403, 'Forbidden', 'text/plain');
  fs.readFile(file, (err, data) => {
    if (err) return send(res, 404, 'Not found', 'text/plain');
    send(res, 200, data, TYPES[path.extname(file).toLowerCase()] || 'application/octet-stream', { 'cache-control': 'no-cache' });
  });
}

const server = http.createServer(async (req, res) => {
  try {
    if (!trusted(req)) return send(res, 403, { error: 'Forbidden' });
    const url = new URL(req.url, `http://${HOST}:${PORT}`);
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'Method not allowed' });
    return serveStatic(req, res, url);
  } catch (e) {
    if (!res.headersSent) send(res, 400, { error: 'Bad request: ' + e.message });
  }
});

// Leftover clones from a crash or a hard stop are removed on start.
async function cleanupClones() {
  let names = [];
  try { names = fs.readdirSync(CLONE_DIR); } catch { return; }
  for (const n of names) if (/^[a-f0-9]{16}$/.test(n)) await removeDir(path.join(CLONE_DIR, n));
}

server.on('error', (e) => {
  if (e.code === 'EADDRINUSE') console.error(`Port ${PORT} is already in use – is Repo-Scanner already running? Open http://localhost:${PORT}`);
  else console.error(e);
  process.exit(1);
});

server.listen(PORT, HOST, () => {
  console.log(`Repo-Scanner ${pkg.version} running at http://localhost:${PORT}`);
  cleanupClones();
});

function shutdown() {
  if (active) active.cancel();
  setTimeout(() => process.exit(0), 300).unref();
  server.close(() => process.exit(0));
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
