'use strict';
// One scan = rules over all files -> optional git history -> optional local AI review + deep check.
// The scanned project is only ever READ. A GitHub clone lives in data/clones/<id> and is removed afterwards.
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');
const { EventEmitter } = require('events');
const rules = require('./rules');
const { listFiles } = require('./files');
const git = require('./git');
const ai = require('./ai');
const { maskValue, maskLine } = require('./mask');
const { DATA_DIR } = require('./settings');

const CLONE_DIR = path.join(DATA_DIR, 'clones');
const SEV = { high: 3, medium: 2, low: 1 };
const REVIEW_CATS = new Set(['apikeys', 'passwords', 'privatekeys', 'emails', 'phones', 'paths', 'ips', 'entropy']);
const KIND_LABEL = { name: 'Person name', address: 'Postal address', private_note: 'Private note', contact: 'Private contact', secret: 'Possible secret', other: 'Private data' };
const PROSE_LINE = /(^|\s)(\/\/|#|\/\*|\*|<!--|--|;|"""|''')\s*\S/;
const WORDS_STRING = /["'`][^"'`]*\p{L}{2,}\s+\p{L}{2,}[^"'`]*["'`]/u;
const COMMON_TOKENS = new Set('users home http https www com org net documents projects desktop downloads appdata local roaming program files settings'.split(' '));
const SAMPLE_NAMES = /\b(john|jane)\s+doe\b|mustermann|^alice$|^bob$|^(alice|bob)\s|lorem ipsum|foo\s*bar/i;
const GITHUB_RE = /^(?:https?:\/\/)?(?:www\.)?github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?(?:[/?#].*)?$/i;

class CancelError extends Error {}
class UserError extends Error {}

function parseTarget(input) {
  const t = String(input || '').trim().replace(/^["']+|["']+$/g, '');
  if (!t) return { type: 'invalid', error: 'Enter a folder path or a GitHub link.' };
  const m = t.match(GITHUB_RE);
  if (m) {
    if (/^\.+$/.test(m[1]) || /^\.+$/.test(m[2])) return { type: 'invalid', error: 'That does not look like a GitHub repo link.' };
    return { type: 'github', url: `https://github.com/${m[1]}/${m[2]}.git`, name: `${m[1]}/${m[2]}` };
  }
  if (/^[a-z][a-z0-9+.-]+:\/\//i.test(t) || /^git@/i.test(t) || /github\.com/i.test(t))
    return { type: 'invalid', error: 'Only GitHub links (https://github.com/owner/repo) or local folders are supported.' };
  const abs = path.resolve(t);
  return { type: 'folder', path: abs, name: path.basename(abs) || abs };
}

function wildcard(p) {
  return new RegExp('^' + p.split('*').map(rules.escapeRe).join('.*') + '$', 'i');
}

async function removeDir(dir) {
  for (let i = 0; i < 4; i++) {
    try { await fsp.rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 150 }); } catch { /* retry */ }
    if (!fs.existsSync(dir)) return true;
    // git pack files are read-only on Windows – make everything writable and try again
    const stack = [dir];
    while (stack.length) {
      const d = stack.pop();
      let es = [];
      try { es = fs.readdirSync(d, { withFileTypes: true }); } catch { continue; }
      for (const e of es) {
        const p = path.join(d, e.name);
        try { fs.chmodSync(p, 0o666); } catch { /* ignore */ }
        if (e.isDirectory()) stack.push(p);
      }
    }
    await new Promise(r => setTimeout(r, 300));
  }
  return !fs.existsSync(dir);
}

function prioOf(ctx) {
  const b = ctx.base.toLowerCase();
  if (['.md', '.txt', '.rst', '.adoc', '.org', ''].includes(ctx.ext) || /readme|notes?|todo|changelog/.test(b)) return 0;
  if (['.json', '.yaml', '.yml', '.toml', '.ini', '.cfg', '.conf', '.env', '.properties', '.sh', '.bash', '.ps1', '.bat', '.cmd', '.sql', '.ipynb', '.xml'].includes(ctx.ext)) return 1;
  if (ctx.isCode) return 2;
  return 3;
}

class Scan extends EventEmitter {
  constructor(opts, settings) {
    super();
    this.setMaxListeners(50);
    this.id = crypto.randomBytes(8).toString('hex');
    this.settings = settings;
    this.opts = { target: String(opts.target || '').trim(), history: !!opts.history, ai: !!opts.ai, model: String(opts.model || '') };
    this.ac = new AbortController();
    this.raw = new Map();
    this.keys = new Set();
    this.lineHits = new Map();
    this.discovery = [];
    this.seq = 0;
    this.lastEmit = 0;
    this.allowRes = (settings.allowValues || []).map(wildcard);
    this.state = {
      id: this.id, target: this.opts.target, name: '', type: '', root: '', status: 'running', error: null,
      options: { history: this.opts.history, ai: this.opts.ai },
      progress: { phase: 'prepare', done: 0, total: 0, label: '' },
      startedAt: Date.now(), finishedAt: null,
      stats: { files: 0, scanned: 0, lines: 0, bytes: 0, binary: 0, tooLarge: 0, unreadable: 0, gitignored: 0, skippedDirs: 0, allowlistedFiles: 0, allowedValues: 0, placeholders: 0, commits: 0, usedGitList: false },
      ai: { status: 'pending', model: '', message: '', reviewed: 0, reviewTotal: 0, dismissed: 0, discoveryChunks: 0, discoveryFiles: 0, discoveryFilesTotal: 0, found: 0 },
      findings: [], dismissed: [], notes: [], tempRemoved: null,
    };
  }

  get signal() { return this.ac.signal; }
  cancel() { if (this.state.status === 'running') this.ac.abort(); }
  check() { if (this.signal.aborted) throw new CancelError('cancelled'); }

  progress(phase, done, total, label, force) {
    this.state.progress = { phase, done, total, label: label || '' };
    const now = Date.now();
    if (force || now - this.lastEmit > 120) {
      this.lastEmit = now;
      this.emit('progress', { ...this.state.progress, findings: this.state.findings.length });
    }
  }

  isAllowedValue(v) { return this.allowRes.some(re => re.test(String(v))); }

  addHit(hit, loc) {
    if (hit.category !== 'custom' && !this.settings.categories[hit.category]) return null;
    if (hit.category !== 'custom' && this.isAllowedValue(hit.value)) { this.state.stats.allowedValues++; return null; }
    const key = [loc.file, loc.line || 0, loc.commit || '', hit.rule, hit.value].join('\u0001');
    if (this.keys.has(key)) return null;
    this.keys.add(key);
    const f = {
      id: ++this.seq, file: loc.file, line: loc.line || 0, commit: loc.commit || null, where: loc.where || '',
      category: hit.category, categoryLabel: rules.CATEGORY_LABEL[hit.category] || hit.category,
      rule: hit.rule, label: hit.label, severity: hit.severity, masked: maskValue(hit.value, hit.category),
      context: loc.context || '', note: hit.note || '', source: hit.source || 'rule', ai: null,
    };
    this.raw.set(f.id, { value: hit.value, valueKey: hit.rule + '\u0001' + hit.value, context: loc.rawContext || [] });
    this.state.findings.push(f);
    this.emit('finding', f);
    return f;
  }

  ctxLines(lines, i, base = 1) {
    const out = [];
    for (let k = Math.max(0, i - 3); k <= Math.min(lines.length - 1, i + 3); k++) out.push({ n: k + base, text: String(lines[k]).slice(0, 400) });
    return out;
  }

  scanText(rel, text) {
    const ctx = rules.fileContext(rel);
    const lines = text.split(/\r?\n/);
    ctx.lines = lines;
    for (let i = 0; i < lines.length; i++) {
      if (!lines[i]) continue;
      ctx.i = i;
      const hits = this.engine.scanLine(lines[i], ctx);
      if (!hits.length) continue;
      this.lineHits.set(rel + '\u0001' + (i + 1), hits);
      const context = maskLine(lines[i], hits);
      const rawContext = this.ctxLines(lines, i);
      for (const h of hits) this.addHit(h, { file: rel, line: i + 1, context, rawContext });
    }
    return lines.length;
  }

  async run() {
    const st = this.state;
    let aiP = Promise.resolve();
    try {
      const t = parseTarget(this.opts.target);
      if (t.type === 'invalid') throw new UserError(t.error);
      st.name = t.name;
      st.type = t.type;
      aiP = this.opts.ai ? this.prepareAI() : Promise.resolve(this.aiOff('disabled', 'AI check switched off.'));
      let root;
      if (t.type === 'github') {
        st.root = t.url;
        this.progress('clone', 0, 1, t.url, true);
        if (!await git.available()) throw new UserError('Git is not installed – it is needed to clone GitHub repos.');
        fs.mkdirSync(CLONE_DIR, { recursive: true });
        this.tmp = path.join(CLONE_DIR, this.id);
        const r = await git.clone(t.url, this.tmp, this.opts.history, this.signal);
        this.check();
        if (r.code !== 0) throw new UserError('Could not clone the repo: ' + ((r.err || '').trim().split('\n').pop() || 'git failed') + ' (private repos need a git login).');
        root = this.tmp;
      } else {
        st.root = t.path;
        let s;
        try { s = await fsp.stat(t.path); } catch { throw new UserError('Folder not found: ' + t.path); }
        if (!s.isDirectory()) throw new UserError('Not a folder: ' + t.path);
        root = t.path;
      }
      this.engine = rules.createEngine(this.settings);
      await this.scanFiles(root);
      if (this.opts.history) await this.scanHistory(root);
      await aiP;
      if (st.ai.status === 'on') {
        await this.aiReview();
        if (st.ai.status === 'on') await this.aiDiscover();
      }
      st.status = 'done';
    } catch (e) {
      if (this.signal.aborted || e instanceof CancelError || e.name === 'AbortError') st.status = 'cancelled';
      else { st.status = 'error'; st.error = e instanceof UserError ? e.message : 'Unexpected error: ' + e.message; }
      await aiP.catch(() => {});
      if (st.ai.status === 'pending' || st.ai.status === 'on') st.ai.status = st.ai.status === 'on' ? 'on' : 'off';
    } finally {
      if (this.engine) st.stats.placeholders = this.engine.stats.placeholders;
      if (this.tmp) st.tempRemoved = await removeDir(this.tmp);
      this.raw.clear();
      this.lineHits.clear();
      this.finish();
      st.finishedAt = Date.now();
      this.emit('done', st);
    }
    return st;
  }

  finish() {
    const order = (a, b) => (SEV[b.severity] - SEV[a.severity]) || a.file.localeCompare(b.file) || (a.line - b.line);
    this.state.findings.sort(order);
    this.state.dismissed.sort(order);
  }

  aiOff(status, message) {
    Object.assign(this.state.ai, { status, message });
  }

  async prepareAI() {
    const { running, models } = await ai.listModels(this.signal);
    if (!running) return this.aiOff('off', 'AI check off – start Ollama / pull a model');
    const wanted = this.opts.model || this.settings.model;
    const model = ai.pickModel(models, wanted, await ai.gpuMemoryBytes()) || (models[0] && models[0].name) || '';
    if (!model) return this.aiOff('off', 'AI check off – start Ollama / pull a model');
    Object.assign(this.state.ai, { status: 'on', model, message: wanted && wanted !== model ? `Model "${wanted}" is not installed – using ${model}.` : '' });
  }

  aiFailed(e) {
    if (this.signal.aborted) throw new CancelError('cancelled');
    const msg = String(e && e.message || e);
    let text = 'AI check stopped: ' + msg.slice(0, 160) + ' – rule results are complete.';
    if (/out of memory|cudaMalloc|insufficient memory/i.test(msg)) text = `AI check stopped – the model "${this.state.ai.model}" does not fit into memory. Pick a smaller model – rule results are complete.`;
    else if (/fetch failed|ECONNREFUSED|timeout|aborted due to timeout/i.test(msg)) text = 'AI check stopped – Ollama did not answer. Rule results are complete.';
    this.aiOff('error', text);
  }

  async scanFiles(root) {
    const st = this.state;
    this.progress('list', 0, 0, 'Listing files…', true);
    const L = await listFiles(root, this.settings, this.signal);
    this.check();
    this.pathFilter = L.filter;
    Object.assign(st.stats, { files: L.files.length, gitignored: L.gitignored, skippedDirs: L.skippedDirs, allowlistedFiles: L.allowlisted, usedGitList: L.usedGit });
    if (L.truncated) st.notes.push('Very large folder: only the first 200,000 files were checked.');
    const maxBytes = this.settings.maxFileSizeKB * 1024;
    const rootReal = await fsp.realpath(root);
    let i = 0;
    for (const rel of L.files) {
      this.check();
      this.progress('files', ++i, L.files.length, rel);
      for (const h of this.engine.scanPath(rel)) this.addHit(h, { file: rel, line: 0 });
      const abs = path.join(rootReal, ...rel.split('/'));
      if (!abs.startsWith(rootReal)) continue;
      let s;
      try { s = await fsp.lstat(abs); } catch { continue; }
      if (!s.isFile()) continue; // symlinks are never followed
      const ctx = rules.fileContext(rel);
      if (s.size > maxBytes) { st.stats.tooLarge++; continue; }
      if (this.settings.skipBinary && ctx.isBinaryExt) { st.stats.binary++; continue; }
      let buf;
      try { buf = await fsp.readFile(abs); } catch { st.stats.unreadable++; continue; }
      const binary = buf.subarray(0, 8000).includes(0);
      if (binary && this.settings.skipBinary) { st.stats.binary++; continue; }
      const text = binary ? buf.toString('latin1').replace(/[^\x20-\x7e\t\n]+/g, '\n') : buf.toString('utf8');
      st.stats.scanned++;
      st.stats.bytes += s.size;
      st.stats.lines += this.scanText(rel, text);
      if (!binary && rules.DISCOVERY_EXT.has(ctx.ext) && !ctx.isLock && !ctx.isMin && s.size > 0 && s.size <= 400 * 1024)
        this.discovery.push({ rel, abs, size: s.size, prio: prioOf(ctx) });
      if (i % 200 === 0) await new Promise(r => setImmediate(r));
    }
    this.progress('files', i, L.files.length, '', true);
  }

  async scanHistory(root) {
    const st = this.state;
    if (!await git.isRepo(root)) { st.notes.push('Git history: this folder is not a git repository – nothing to check.'); return; }
    const max = this.settings.maxHistoryCommits;
    const prefix = await git.prefix(root);
    const total = await git.commitCount(root, max, this.signal);
    this.check();
    st.stats.commits = total;
    if (total >= max) st.notes.push(`Git history: only the newest ${max} commits were checked (change in Settings).`);
    this.progress('history', 0, total, 'Commit authors…', true);

    const current = new Set([...this.raw.values()].map(r => r.valueKey));
    const ctxMsg = rules.fileContext('COMMIT_MSG');
    const onlyHistory = (h) => {
      const k = h.rule + '\u0001' + h.value;
      if (current.has(k)) return false;
      current.add(k);
      return true;
    };

    // 1) authors
    const seen = new Set();
    for (const a of await git.authors(root, max, this.signal)) {
      const email = (a.email || '').trim();
      const ident = `${a.name} <${email}>`;
      for (const h of this.engine.scanLine(ident, ctxMsg)) if (h.category === 'custom' && onlyHistory(h)) this.addHit(h, { file: '(git history)', commit: a.commit, where: 'commit author', context: maskLine(ident, [h]) });
      if (!this.settings.categories.gitauthor || !email || seen.has(email.toLowerCase())) continue;
      seen.add(email.toLowerCase());
      if (rules.isPlaceholder(email) || /@(example\.(com|org|net)|localhost)$/i.test(email)) continue;
      this.addHit({ rule: 'git-author', label: 'Commit author e-mail', category: 'gitauthor', severity: 'medium', value: email, note: `Public on every commit by this author (${a.count}×). Use your GitHub noreply address.` },
        { file: '(git history)', commit: a.commit, where: 'commit author', context: `${maskValue(a.name, 'gitauthor')} <${maskValue(email, 'emails')}>` });
    }
    this.check();

    // 2) commit messages
    for (const msg of await git.messages(root, max, this.signal)) {
      msg.lines.forEach((line, i) => {
        if (!line) return;
        const hits = this.engine.scanLine(line, ctxMsg).filter(onlyHistory);
        for (const h of hits) this.addHit(h, { file: '(commit message)', line: i + 1, commit: msg.commit, where: 'commit message', context: maskLine(line, hits), rawContext: [{ n: i + 1, text: line.slice(0, 400) }] });
      });
    }
    this.check();

    // 3) every added line in every commit
    let commits = 0, buf = null, skipFile = false;
    const seenPaths = new Set();
    const relOf = (f) => (prefix && f.startsWith(prefix) ? f.slice(prefix.length) : f);
    const flush = () => {
      if (!buf) return;
      const rel = relOf(buf.file);
      const ctx = rules.fileContext(rel);
      const lines = buf.lines.map(l => l.text);
      ctx.lines = lines;
      for (let i = 0; i < lines.length; i++) {
        if (!lines[i]) continue;
        ctx.i = i;
        const hits = this.engine.scanLine(lines[i], ctx).filter(onlyHistory);
        if (!hits.length) continue;
        const context = maskLine(lines[i], hits);
        const rawContext = this.ctxLines(lines, i, buf.lines[0].n);
        for (const h of hits) this.addHit({ ...h, note: 'Only in the git history – anyone who clones the repo can still see it.' }, { file: rel, line: buf.lines[i].n, commit: buf.commit, where: 'git history', context, rawContext });
      }
      buf = null;
    };
    await git.patches(root, max, this.signal, {
      onCommit: (c) => { flush(); commits++; this.progress('history', commits, total, 'Commit ' + c); },
      onFile: (c, file) => {
        flush();
        const rel = relOf(file);
        skipFile = this.pathFilter.skipRel(rel) || this.pathFilter.allowed(rel) || (this.settings.skipBinary && rules.fileContext(rel).isBinaryExt);
        if (!seenPaths.has(rel)) {
          seenPaths.add(rel);
          for (const h of this.engine.scanPath(rel)) if (onlyHistory(h)) this.addHit({ ...h, note: (h.note ? h.note + ' ' : '') + 'It was committed in the past (still in the history).' }, { file: rel, commit: c, where: 'git history' });
        }
      },
      onAdd: (c, file, n, text) => {
        if (skipFile || this.signal.aborted) return;
        if (buf && (buf.file !== file || buf.commit !== c || n !== buf.next || buf.lines.length >= 400)) flush();
        if (!buf) buf = { commit: c, file, lines: [], next: n };
        buf.lines.push({ n, text: text.length > 20000 ? text.slice(0, 20000) : text });
        buf.next = n + 1;
      },
    });
    flush();
    this.check();
    this.progress('history', total, total, '', true);
  }

  async aiReview() {
    const st = this.state;
    const groups = new Map();
    for (const f of st.findings) {
      if (!REVIEW_CATS.has(f.category) || f.source !== 'rule') continue;
      const r = this.raw.get(f.id);
      if (!r || (!f.line && !r.context.length)) continue;
      if (!groups.has(r.valueKey)) groups.set(r.valueKey, []);
      groups.get(r.valueKey).push(f);
    }
    let list = [...groups.values()];
    const max = this.settings.aiMaxReview;
    if (list.length > max) {
      st.notes.push(`AI review checked ${max} of ${list.length} different values (limit in Settings) – the rest is shown unreviewed.`);
      list = list.sort((a, b) => SEV[b[0].severity] - SEV[a[0].severity]).slice(0, max);
    }
    st.ai.reviewTotal = list.length;
    const B = 6;
    for (let i = 0; i < list.length; i += B) {
      this.check();
      this.progress('ai-review', i, list.length, 'AI is checking the findings…', true);
      const batch = list.slice(i, i + B);
      const items = batch.map(g => {
        const f = g[0], r = this.raw.get(f.id);
        return { file: f.file, line: f.line, where: f.where, label: f.label, value: r.value, context: r.context.length ? r.context : [{ n: f.line, text: r.value }] };
      });
      let res;
      try { res = await ai.review(st.ai.model, items, this.signal); } catch (e) { this.aiFailed(e); break; }
      batch.forEach((g, k) => {
        const v = res.get(k);
        if (!v) return;
        st.ai.reviewed++;
        const raw = this.raw.get(g[0].id).value;
        const clean = { verdict: v.verdict, reason: this.scrub(v.reason, raw) };
        for (const f of g) {
          f.ai = clean;
          if (v.verdict === 'example') {
            st.findings.splice(st.findings.indexOf(f), 1);
            st.dismissed.push(f);
            st.ai.dismissed++;
          }
        }
      });
      this.emit('refresh');
    }
    this.progress('ai-review', list.length, list.length, '', true);
  }

  async aiDiscover() {
    const st = this.state;
    if (!this.settings.categories.personal) return;
    const budget = this.settings.aiMaxChunks;
    const files = this.discovery.sort((a, b) => a.prio - b.prio || a.size - b.size);
    st.ai.discoveryFilesTotal = files.length;
    if (!files.length || !budget) return;
    // Only text and comments go to the model – that is where names, addresses and private notes live.
    const plan = [];
    for (const file of files) {
      let text;
      try { text = await fsp.readFile(file.abs, 'utf8'); } catch { continue; }
      const lines = text.split(/\r?\n/);
      const prose = file.prio === 0;
      const picked = [];
      lines.forEach((l, i) => { if (l.trim().length > 2 && (prose || PROSE_LINE.test(l) || WORDS_STRING.test(l))) picked.push({ n: i + 1, text: l.length > 300 ? l.slice(0, 300) : l }); });
      const chunks = [];
      let cur = [], chars = 0;
      for (const p of picked) {
        if (cur.length && (cur.length >= 60 || chars + p.text.length > 3500)) { chunks.push(cur); cur = []; chars = 0; }
        cur.push(p); chars += p.text.length + 8;
      }
      if (cur.length) chunks.push(cur);
      plan.push({ file, lines, chunks });
    }
    const total = Math.min(budget, plan.reduce((n, p) => n + p.chunks.length, 0));
    let used = 0;
    for (const { file, lines, chunks } of plan) {
      let complete = true;
      for (const chunk of chunks) {
        if (used >= budget) { complete = false; break; }
        this.check();
        this.progress('ai-deep', used, total, file.rel, true);
        let items;
        try { items = await ai.discover(st.ai.model, file.rel, chunk, this.signal); } catch (e) { this.aiFailed(e); return; }
        used++;
        st.ai.discoveryChunks = used;
        for (const it of items) this.addAIItem(file.rel, lines, chunk, it);
      }
      if (complete) st.ai.discoveryFiles++;
      if (chunks.length) this.emit('refresh');
    }
    if (st.ai.discoveryFiles < plan.length)
      st.notes.push(`AI deep check read ${st.ai.discoveryFiles} of ${plan.length} text files (limit: ${budget} chunks – raise it in Settings for big projects).`);
    this.progress('ai-deep', total, total, '', true);
  }

  // Masks the scanned value (and anything else the rules recognise) inside an AI-written reason.
  scrub(reason, value) {
    let r = String(reason || '').slice(0, 200);
    if (value && value.length >= 3) {
      r = r.split(value).join('[value]');
      // parts of the value too, e.g. the user name of a path or the local part of an e-mail
      for (const t of String(value).split(/[^\p{L}\p{N}_+-]+/u)) {
        if (t.length >= 4 && !COMMON_TOKENS.has(t.toLowerCase())) r = r.split(t).join(t[0] + '…');
      }
    }
    const hits = this.engine.scanLine(r, rules.fileContext('reason.txt'));
    return hits.length ? maskLine(r, hits, 400) : r;
  }

  addAIItem(rel, lines, chunk, it) {
    const value = String(it.value || '').trim();
    const kind = it.kind;
    if (!KIND_LABEL[kind] || kind === 'secret' || kind === 'other') return; // secrets are the rules' job
    if (value.length < 3 || value.length > 300 || SAMPLE_NAMES.test(value)) return;
    if (/[_{}()=;<>$\\]|^\w+\.\w+$/.test(value) || /^[A-Z0-9_]+$/.test(value)) return; // code, not personal data
    const words = value.split(/\s+/).filter(Boolean);
    if (kind === 'name' && (words.length < 2 || words.length > 4 || !words.every(w => /^\p{Lu}[\p{L}'.-]+$/u.test(w)))) return;
    if (kind === 'address' && (words.length < 2 || !/\d/.test(value) || !/\p{L}{3}/u.test(value))) return;
    if ((kind === 'private_note' || kind === 'contact') && words.length < 3 && !/@|\+?\d[\d \/-]{6,}/.test(value)) return;
    // The value must really be in the text near the given line – otherwise the model made it up.
    const want = Number(it.line);
    const nums = chunk.map(c => c.n).sort((a, b) => Math.abs(a - want) - Math.abs(b - want));
    let idx = -1, pos = -1;
    for (const n of nums) {
      const l = lines[n - 1] || '';
      pos = l.indexOf(value);
      if (pos < 0) pos = l.toLowerCase().indexOf(value.toLowerCase());
      if (pos >= 0) { idx = n - 1; break; }
    }
    if (idx < 0) return;
    const existing = this.lineHits.get(rel + '\u0001' + (idx + 1)) || [];
    if (existing.some(h => pos >= h.start && pos + value.length <= h.end)) return; // already covered by a rule
    const raw = lines[idx].slice(pos, pos + value.length);
    const hit = { rule: 'ai-' + kind, label: KIND_LABEL[kind], category: 'personal', severity: SEV[it.severity] ? it.severity : 'medium', value: raw, start: pos, end: pos + value.length, note: '', source: 'ai' };
    const f = this.addHit(hit, { file: rel, line: idx + 1, context: maskLine(lines[idx], [...existing, hit]) });
    if (f) {
      f.ai = { verdict: 'found', reason: this.scrub(it.reason, raw) };
      existing.push(hit);
      this.lineHits.set(rel + '\u0001' + (idx + 1), existing);
      this.state.ai.found++;
      // Other findings on this line showed the context before the AI hit was known – mask it there too.
      const ctx = maskLine(lines[idx], existing);
      for (const g of this.state.findings) if (g.file === rel && g.line === idx + 1 && !g.commit) g.context = ctx;
    }
  }
}

module.exports = { Scan, parseTarget, removeDir, CLONE_DIR };
