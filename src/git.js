'use strict';
// Read-only git helpers. Arguments are always passed as an array (no shell), and
// repo-controlled hooks (fsmonitor, external diff, textconv, pager) are switched off.
const { spawn } = require('child_process');
const readline = require('readline');

const SAFE = ['-c', 'core.fsmonitor=false', '-c', 'core.quotepath=off', '-c', 'diff.external=', '-c', 'core.pager=cat', '-c', 'core.hooksPath=', '--no-pager'];
const ENV = { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1', GIT_OPTIONAL_LOCKS: '0', GIT_PAGER: 'cat' };

function spawnGit(args, cwd, signal) {
  return spawn('git', [...SAFE, ...args], { cwd, env: ENV, windowsHide: true, signal, stdio: ['ignore', 'pipe', 'pipe'] });
}

function run(args, cwd, signal) {
  return new Promise((resolve) => {
    let p;
    try { p = spawnGit(args, cwd, signal); } catch (e) { return resolve({ code: -1, out: '', err: String(e.message) }); }
    const out = [], err = [];
    p.stdout.on('data', d => out.push(d));
    p.stderr.on('data', d => { if (err.length < 200) err.push(d); });
    p.on('error', e => resolve({ code: -1, out: '', err: String(e.message) }));
    p.on('close', code => resolve({ code, out: Buffer.concat(out).toString('utf8'), err: Buffer.concat(err).toString('utf8') }));
  });
}

// Line-by-line streaming for big outputs (git log -p).
function stream(args, cwd, signal, onLine) {
  return new Promise((resolve) => {
    let p;
    try { p = spawnGit(args, cwd, signal); } catch (e) { return resolve({ code: -1, err: String(e.message) }); }
    let err = '';
    p.stderr.on('data', d => { if (err.length < 4000) err += d; });
    const rl = readline.createInterface({ input: p.stdout, crlfDelay: Infinity });
    rl.on('line', line => { if (onLine(line) === false) p.kill(); });
    p.on('error', e => resolve({ code: -1, err: String(e.message) }));
    p.on('close', code => resolve({ code, err }));
  });
}

async function available() { return (await run(['--version'], process.cwd())).code === 0; }
async function isRepo(dir) { const r = await run(['rev-parse', '--is-inside-work-tree'], dir); return r.code === 0 && r.out.trim() === 'true'; }
async function prefix(dir) { const r = await run(['rev-parse', '--show-prefix'], dir); return r.code === 0 ? r.out.trim() : ''; }

async function lsFiles(dir, signal) {
  const r = await run(['ls-files', '-z', '-c', '-o', '--exclude-standard'], dir, signal);
  return r.code === 0 ? r.out.split('\0').filter(Boolean) : null;
}
async function ignoredCount(dir, signal) {
  const r = await run(['ls-files', '-z', '-o', '-i', '--exclude-standard', '--directory'], dir, signal);
  return r.code === 0 ? r.out.split('\0').filter(Boolean).length : 0;
}
async function commitCount(dir, max, signal) {
  const r = await run(['rev-list', '--all', '--count', `--max-count=${max}`, '--', '.'], dir, signal);
  return r.code === 0 ? Number(r.out.trim()) || 0 : 0;
}

async function clone(url, dest, full, signal) {
  const args = ['clone', '--quiet', '--no-tags', '-c', 'core.symlinks=false', '-c', 'core.longpaths=true'];
  if (!full) args.push('--depth', '1');
  args.push('--', url, dest);
  return run(args, process.cwd(), signal);
}

async function authors(dir, max, signal) {
  const r = await run(['log', '--all', `--max-count=${max}`, '--format=%an%x00%ae%x00%cn%x00%ce%x00%h', '--', '.'], dir, signal);
  if (r.code !== 0) return [];
  const seen = new Map();
  for (const line of r.out.split('\n')) {
    const [an, ae, cn, ce, h] = line.split('\0');
    if (!h) continue;
    for (const [name, email] of [[an, ae], [cn, ce]]) {
      const k = (email || '').toLowerCase() + '|' + name;
      if (!seen.has(k)) seen.set(k, { name, email, commit: h, count: 0 });
      seen.get(k).count++;
    }
  }
  return [...seen.values()];
}

async function messages(dir, max, signal) {
  const r = await run(['log', '--all', `--max-count=${max}`, '--format=%x01%h%x00%B', '--', '.'], dir, signal);
  if (r.code !== 0) return [];
  return r.out.split('\x01').filter(Boolean).map(chunk => {
    const i = chunk.indexOf('\0');
    return { commit: chunk.slice(0, i), lines: chunk.slice(i + 1).split('\n') };
  });
}

function unquotePath(p) {
  if (p.startsWith('"') && p.endsWith('"')) p = p.slice(1, -1).replace(/\\(["\\])/g, '$1').replace(/\\t/g, '\t');
  return p.replace(/^b\//, '');
}

// Calls onAdd(commit, file, lineNo, text, hunkLines) for every added line in the history.
async function patches(dir, max, signal, { onCommit, onFile, onAdd }) {
  let commit = '', file = null, inHeader = false, lineNo = 0;
  return stream(['log', '--all', '-p', `--max-count=${max}`, '--no-color', '--no-ext-diff', '--no-textconv', '--no-renames', '--unified=0', '--format=%x00C%x00%h', '--', '.'], dir, signal, (line) => {
    if (line.startsWith('\0C\0')) { commit = line.slice(3); file = null; inHeader = false; if (onCommit) onCommit(commit); return; }
    if (line.startsWith('diff --git ')) { inHeader = true; file = null; return; }
    if (inHeader) {
      if (line.startsWith('+++ ')) {
        const p = line.slice(4);
        file = p === '/dev/null' ? null : unquotePath(p);
        if (file && onFile) onFile(commit, file);
      } else if (line.startsWith('@@')) {
        inHeader = false;
        const m = line.match(/\+(\d+)/); lineNo = m ? Number(m[1]) : 0;
      }
      return;
    }
    if (line.startsWith('@@')) { const m = line.match(/\+(\d+)/); lineNo = m ? Number(m[1]) : 0; return; }
    if (!file) return;
    if (line.startsWith('+')) { onAdd(commit, file, lineNo, line.slice(1)); lineNo++; }
  });
}

module.exports = { available, isRepo, prefix, lsFiles, ignoredCount, commitCount, clone, authors, messages, patches };
