'use strict';
(() => {
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const SEV = { high: 3, medium: 2, low: 1 };
  const STEPS = [['clone', 'Clone'], ['files', 'Files'], ['history', 'Git history'], ['ai-review', 'AI review'], ['ai-deep', 'AI deep check']];
  const LIST_FIELDS = ['forbiddenWords', 'allowValues', 'allowPaths', 'skipDirs'];
  const NUM_FIELDS = ['maxFileSizeKB', 'maxHistoryCommits', 'aiMaxReview', 'aiMaxChunks'];
  const BOOL_FIELDS = ['skipBinary', 'respectGitignore'];

  let settings = null, categories = [], scan = null, es = null, renderQueued = false;
  const filter = { sev: new Set(), cat: new Set() };

  async function api(path, opts = {}) {
    const r = await fetch(path, { ...opts, headers: { 'content-type': 'application/json', ...(opts.headers || {}) } });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || r.statusText);
    return j;
  }

  // ---------- settings ----------
  let saveTimer = null;
  function queueSave(patch) {
    Object.assign(pending, patch);
    clearTimeout(saveTimer);
    saveTimer = setTimeout(flushSave, 450);
  }
  const pending = {};
  async function flushSave() {
    const patch = { ...pending };
    for (const k of Object.keys(pending)) delete pending[k];
    if (!Object.keys(patch).length) return;
    try {
      settings = (await api('/api/settings', { method: 'PUT', body: JSON.stringify(patch) })).settings;
      const s = $('saved'); s.textContent = 'Saved'; s.classList.add('show'); setTimeout(() => s.classList.remove('show'), 1200);
    } catch (e) { $('saved').textContent = 'Not saved: ' + e.message; $('saved').classList.add('show'); }
  }

  function fillSettings() {
    const box = $('cats');
    box.textContent = '';
    for (const c of categories) {
      const l = el('label', 'check');
      const i = el('input'); i.type = 'checkbox'; i.checked = !!settings.categories[c.id];
      i.addEventListener('change', () => { settings.categories[c.id] = i.checked; queueSave({ categories: { [c.id]: i.checked } }); });
      l.append(i, el('span', null, c.label));
      box.append(l);
    }
    for (const k of LIST_FIELDS) $(k).value = (settings[k] || []).join('\n');
    for (const k of NUM_FIELDS) $(k).value = settings[k];
    for (const k of BOOL_FIELDS) $(k).checked = !!settings[k];
    $('optHistory').checked = !!settings.history;
    $('optAI').checked = !!settings.ai;
    const dl = $('recent'); dl.textContent = '';
    for (const t of settings.recentTargets || []) { const o = el('option'); o.value = t; dl.append(o); }
    if (!$('target').value && settings.recentTargets && settings.recentTargets[0]) $('target').value = settings.recentTargets[0];
  }

  function bindSettings() {
    for (const k of LIST_FIELDS) $(k).addEventListener('input', () => queueSave({ [k]: $(k).value.split('\n') }));
    for (const k of NUM_FIELDS) $(k).addEventListener('change', () => queueSave({ [k]: Number($(k).value) }));
    for (const k of BOOL_FIELDS) $(k).addEventListener('change', () => queueSave({ [k]: $(k).checked }));
    $('optHistory').addEventListener('change', () => queueSave({ history: $('optHistory').checked }));
    $('optAI').addEventListener('change', () => { queueSave({ ai: $('optAI').checked }); $('model').disabled = !$('optAI').checked; });
    $('model').addEventListener('change', () => queueSave({ model: $('model').value }));
  }

  // ---------- AI status ----------
  async function loadAI() {
    let info = { running: false, models: [], model: '' };
    try { info = await api('/api/ai'); } catch { /* server busy */ }
    const pill = $('aiPill'), sel = $('model');
    const cur = sel.value || (settings && settings.model) || info.model;
    sel.textContent = '';
    if (!info.running || !info.models.length) {
      pill.className = 'ai-pill off';
      $('aiText').textContent = 'AI check off – start Ollama / pull a model';
      const o = el('option', null, 'no model'); o.value = ''; sel.append(o); sel.disabled = true;
      return;
    }
    for (const m of info.models) { const o = el('option', null, m.name + (m.params ? `  (${m.params})` : '')); o.value = m.name; sel.append(o); }
    sel.value = info.models.some(m => m.name === cur) ? cur : info.model;
    sel.disabled = !$('optAI').checked;
    pill.className = 'ai-pill on';
    $('aiText').textContent = 'AI ready · ' + sel.value.replace(/^hf\.co\/[^/]+\//, '');
    $('aiPill').title = 'Local AI via Ollama: ' + sel.value;
  }

  // ---------- scanning ----------
  async function startScan(ev) {
    ev.preventDefault();
    const target = $('target').value.trim();
    if (!target) { $('target').focus(); return; }
    await flushSave();
    $('scanBtn').disabled = true;
    try {
      const { id } = await api('/api/scan', { method: 'POST', body: JSON.stringify({ target, history: $('optHistory').checked, ai: $('optAI').checked, model: $('model').value || undefined }) });
      settings.recentTargets = [target, ...(settings.recentTargets || []).filter(t => t !== target)].slice(0, 8);
      filter.sev.clear(); filter.cat.clear();
      attach(id);
    } catch (e) {
      $('scanBtn').disabled = false;
      showError(e.message);
    }
  }

  function showError(msg) {
    scan = { status: 'error', error: msg, findings: [], dismissed: [], notes: [], stats: {}, ai: {}, options: {}, summary: 'Scan failed' };
    render();
  }

  function attach(id) {
    if (es) es.close();
    selectTab('results');
    es = new EventSource(`/api/scan/${id}/events`);
    es.addEventListener('snapshot', (e) => { scan = JSON.parse(e.data); render(); });
    es.addEventListener('progress', (e) => { if (scan) { scan.progress = JSON.parse(e.data); renderProgress(); } });
    es.addEventListener('finding', (e) => { if (scan) { scan.findings.push(JSON.parse(e.data)); queueRender(); } });
    es.addEventListener('done', (e) => { scan = JSON.parse(e.data); es.close(); es = null; render(); loadAI(); });
    es.onerror = () => { if (es && es.readyState === 2) es = null; };
  }

  function queueRender() {
    if (renderQueued) return;
    renderQueued = true;
    setTimeout(() => { renderQueued = false; render(); }, 250);
  }

  function renderProgress() {
    const running = scan && scan.status === 'running';
    $('progress').classList.toggle('hidden', !running);
    $('scanBtn').disabled = running;
    $('browse').disabled = running;
    if (!running) return;
    const p = scan.progress || {};
    const steps = STEPS.filter(([k]) => (k !== 'clone' || scan.type === 'github') && (k !== 'history' || scan.options.history) && (!k.startsWith('ai') || scan.options.ai));
    const order = ['prepare', 'clone', 'list', 'files', 'history', 'ai-review', 'ai-deep'];
    const now = order.indexOf(p.phase === 'list' ? 'files' : p.phase);
    const box = $('steps'); box.textContent = '';
    for (const [k, label] of steps) {
      const i = order.indexOf(k);
      box.append(el('span', 'step' + (i === now ? ' now' : i < now ? ' done' : ''), label));
    }
    const fill = $('fill');
    const det = p.total > 0;
    fill.classList.toggle('indet', !det);
    fill.style.width = det ? Math.min(100, (p.done / p.total) * 100).toFixed(1) + '%' : '30%';
    $('plabel').textContent = p.label || '';
    $('pcount').textContent = det ? `${p.done.toLocaleString()} / ${p.total.toLocaleString()}` : '';
  }

  function where(f) {
    if (!f.line) return '—';
    return 'L' + f.line;
  }

  function hitRow(f) {
    const row = el('div', 'hit');
    row.append(el('div', 'meta', where(f)));
    const body = el('div');
    const title = el('div', 'title');
    title.append(el('span', 'sev ' + f.severity, f.severity), el('span', 'label', f.label));
    if (f.masked && f.masked !== f.file) title.append(el('span', 'val', f.masked));
    if (f.commit) title.append(el('span', 'tag hist', (f.where === 'git history' ? 'history ' : f.where + ' ') + f.commit));
    if (f.source === 'ai') title.append(el('span', 'tag ai', f.ai && f.ai.verdict === 'unsure' ? 'AI: unsure' : 'found by AI'));
    else if (f.ai) title.append(el('span', 'tag ai', 'AI: ' + f.ai.verdict));
    title.append(el('span', 'tag', f.categoryLabel));
    body.append(title);
    row.append(body);
    const why = [f.ai && f.ai.reason, f.note].filter(Boolean).join(' – ');
    if (why) row.append(el('div', 'why', why));
    if (f.context) row.append(el('div', 'ctx', f.context));
    return row;
  }

  function groupByFile(list) {
    const map = new Map();
    for (const f of list) { if (!map.has(f.file)) map.set(f.file, []); map.get(f.file).push(f); }
    return [...map.entries()].sort((a, b) => Math.max(...b[1].map(f => SEV[f.severity])) - Math.max(...a[1].map(f => SEV[f.severity])) || a[0].localeCompare(b[0]));
  }

  function renderFilters(list) {
    const box = $('filters'); box.textContent = '';
    if (!list.length) return;
    const chip = (set, key, label, n) => {
      const c = el('button', 'chip' + (set.has(key) ? ' on' : ''), `${label} ${n}`);
      c.type = 'button';
      c.addEventListener('click', () => { set.has(key) ? set.delete(key) : set.add(key); render(); });
      box.append(c);
    };
    for (const s of ['high', 'medium', 'low']) { const n = list.filter(f => f.severity === s).length; if (n) chip(filter.sev, s, s[0].toUpperCase() + s.slice(1), n); }
    const cats = new Map();
    for (const f of list) cats.set(f.category, { label: f.categoryLabel, n: (cats.get(f.category)?.n || 0) + 1 });
    for (const [k, v] of cats) chip(filter.cat, k, v.label, v.n);
  }

  function fmtDur(ms) { return ms < 1000 ? ms + ' ms' : (ms / 1000).toFixed(1) + ' s'; }

  function render() {
    renderProgress();
    if (!scan) { $('empty').classList.remove('hidden'); $('result').classList.add('hidden'); return; }
    $('empty').classList.add('hidden');
    $('result').classList.remove('hidden');
    const list = scan.findings;
    const files = new Set(list.map(f => f.file)).size;
    const running = scan.status === 'running';
    const sum = $('summary');
    let head = scan.summary;
    if (running) head = list.length ? `${list.length} problem${list.length === 1 ? '' : 's'} in ${files} file${files === 1 ? '' : 's'} so far…` : 'Scanning…';
    if (scan.status === 'error') head = 'Scan failed';
    $('shead').textContent = head;
    sum.className = 'summary ' + (running ? '' : scan.status === 'error' ? 'bad' : list.length === 0 ? (scan.status === 'done' ? 'clean' : 'warn') : list.some(f => f.severity === 'high') ? 'bad' : 'warn');
    const st = scan.stats || {};
    const sub = [];
    if (scan.status === 'error') sub.push(scan.error);
    else {
      if (scan.name) sub.push(scan.name);
      if (st.files != null) sub.push(`${(st.scanned || 0).toLocaleString()} of ${(st.files || 0).toLocaleString()} files scanned`);
      if (st.lines) sub.push(`${st.lines.toLocaleString()} lines`);
      if (scan.options && scan.options.history) sub.push(`${st.commits || 0} commits`);
      if (scan.ai && scan.ai.status === 'on') sub.push('AI: ' + scan.ai.model);
      if (st.placeholders) sub.push(`${st.placeholders} placeholder${st.placeholders === 1 ? '' : 's'} ignored`);
      if (scan.finishedAt) sub.push(fmtDur(scan.finishedAt - scan.startedAt));
    }
    $('ssub').textContent = sub.join(' · ');
    const exp = $('export');
    exp.classList.toggle('hidden', running || !scan.id || scan.status === 'error' && !list.length);
    if (scan.id) exp.href = `/api/scan/${scan.id}/report.md`;

    const aimsg = $('aimsg');
    const a = scan.ai || {};
    const showAi = scan.options && scan.options.ai && a.message && a.status !== 'pending';
    aimsg.classList.toggle('hidden', !showAi);
    if (showAi) aimsg.textContent = a.message;

    renderFilters(list);
    const shown = list.filter(f => (!filter.sev.size || filter.sev.has(f.severity)) && (!filter.cat.size || filter.cat.has(f.category)));
    const box = $('findings'); box.textContent = '';
    for (const [file, hits] of groupByFile(shown)) {
      const card = el('div', 'file');
      const h = el('div', 'fhead');
      h.append(el('span', 'fname', file), el('span', 'fcount', `${hits.length} finding${hits.length === 1 ? '' : 's'}`));
      card.append(h);
      for (const f of hits.sort((x, y) => (SEV[y.severity] - SEV[x.severity]) || x.line - y.line)) card.append(hitRow(f));
      box.append(card);
    }

    const dis = scan.dismissed || [];
    $('dismissedBox').classList.toggle('hidden', !dis.length);
    $('dismissedHead').textContent = `${dis.length} dismissed by the AI as examples / placeholders`;
    const db = $('dismissed'); db.textContent = '';
    for (const f of dis) { const r = hitRow(f); r.querySelector('.meta').textContent = (f.file.length > 28 ? '…' + f.file.slice(-27) : f.file) + (f.line ? ':' + f.line : ''); db.append(r); }

    const notes = $('notes'); notes.textContent = '';
    const allNotes = [...(scan.notes || [])];
    if (st.gitignored) allNotes.push(`${st.gitignored} file(s)/folder(s) ignored via .gitignore were skipped (they never get pushed).`);
    if (st.binary || st.tooLarge) allNotes.push(`Skipped: ${st.binary || 0} binary, ${st.tooLarge || 0} larger than ${settings ? settings.maxFileSizeKB : '?'} KB.`);
    if (st.allowlistedFiles || st.allowedValues) allNotes.push(`Allowed by your lists: ${st.allowlistedFiles || 0} file(s), ${st.allowedValues || 0} value(s).`);
    if (scan.type === 'github' && scan.tempRemoved != null) allNotes.push(scan.tempRemoved ? 'Temporary clone deleted.' : 'Temporary clone could not be deleted yet – it is removed on next start.');
    if (scan.status === 'cancelled') allNotes.unshift('Scan was cancelled – the list is incomplete.');
    if (!running) allNotes.push('Nothing in the project was changed. Values are masked.');
    for (const n of allNotes) notes.append(el('p', null, n));
  }

  // ---------- tabs & misc ----------
  function selectTab(name) {
    for (const t of document.querySelectorAll('.tab')) t.classList.toggle('active', t.dataset.tab === name);
    $('tab-results').classList.toggle('hidden', name !== 'results');
    $('tab-settings').classList.toggle('hidden', name !== 'settings');
  }

  async function init() {
    const st = await api('/api/state');
    settings = st.settings;
    categories = st.categories;
    $('ver').textContent = 'v' + st.version;
    if (st.platform !== 'win32') $('browse').classList.add('hidden');
    fillSettings();
    bindSettings();
    for (const t of document.querySelectorAll('.tab')) t.addEventListener('click', () => selectTab(t.dataset.tab));
    $('scanForm').addEventListener('submit', startScan);
    $('cancel').addEventListener('click', () => { if (scan && scan.id) api(`/api/scan/${scan.id}/cancel`, { method: 'POST', body: '{}' }); });
    $('browse').addEventListener('click', async () => {
      $('browse').disabled = true;
      try { const r = await api('/api/pick-folder', { method: 'POST', body: '{}' }); if (r.path) $('target').value = r.path; } catch { /* ignore */ }
      $('browse').disabled = false;
    });
    await loadAI();
    if (st.scan) { scan = st.scan; render(); if (scan.status === 'running') attach(scan.id); }
    setInterval(() => { if (!scan || scan.status !== 'running') loadAI(); }, 20000);
  }

  init().catch(e => showError('Could not reach the Repo-Scanner server: ' + e.message));
})();
