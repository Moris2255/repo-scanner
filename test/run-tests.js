'use strict';
// End-to-end tests: node test/run-tests.js   (add --no-ai to skip the Ollama part, --no-net to skip GitHub)
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const http = require('http');
const { spawn } = require('child_process');

const WORK = path.join(__dirname, '..', 'data', 'test-run');
process.env.REPO_SCANNER_DATA = path.join(WORK, 'data');
fs.rmSync(WORK, { recursive: true, force: true });
fs.mkdirSync(WORK, { recursive: true });

const { Scan } = require('../src/scan');
const { DEFAULTS, sanitize } = require('../src/settings');
const { buildMarkdown } = require('../src/report');
const ai = require('../src/ai');
const { buildDirty, buildClean, PERSON, DOC_IP } = require('./fixtures');

const args = new Set(process.argv.slice(2));
let failed = 0, passed = 0;
function ok(cond, name, extra) {
  if (cond) { passed++; console.log('  ✓ ' + name); }
  else { failed++; console.log('  ✗ ' + name + (extra ? '\n      ' + extra : '')); }
}
const settingsWith = (patch) => sanitize(patch, { ...DEFAULTS, categories: { ...DEFAULTS.categories } });
async function scan(target, opts, patch = {}) {
  const s = new Scan({ target, ...opts }, settingsWith(patch));
  return s.run();
}
function snapshot(dir) {
  const h = crypto.createHash('sha256');
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else { const st = fs.statSync(p); h.update(p + '|' + st.size + '|' + st.mtimeMs + '|'); h.update(fs.readFileSync(p)); }
    }
  };
  walk(dir);
  return h.digest('hex');
}
const has = (st, file, rule) => st.findings.some(f => f.file === file && (!rule || f.rule === rule));
const rulesIn = (st, file) => st.findings.filter(f => f.file === file).map(f => f.rule).sort();
const leak = (st, values) => { const txt = JSON.stringify(st) + buildMarkdown(st); return values.filter(v => txt.includes(v)); };

(async () => {
  const dirty = path.join(WORK, 'dirty'), clean = path.join(WORK, 'clean');
  const planted = buildDirty(dirty);
  buildClean(clean);
  const before = { dirty: snapshot(dirty), clean: snapshot(clean) };
  const secretValues = [...Object.values(planted.secrets), planted.oldHf, PERSON.email];

  console.log('\n1) Dirty repo – rules only');
  let st = await scan(dirty, { history: false, ai: false }, { forbiddenWords: ['Hofmann'] });
  ok(st.status === 'done', 'scan finished');
  const cfg = rulesIn(st, 'src/config.js');
  for (const r of ['openai', 'anthropic', 'github', 'huggingface', 'google', 'aws-id']) ok(cfg.includes(r), `src/config.js: ${r} key found`);
  ok(cfg.includes('custom'), 'src/config.js: forbidden word "Hofmann" found');
  ok(has(st, '.env', 'env-file') && has(st, '.env', 'stripe') && has(st, '.env', 'password-assign'), '.env: file + Stripe key + password found', JSON.stringify(rulesIn(st, '.env')));
  const yml = rulesIn(st, 'config/settings.yaml');
  for (const r of ['email', 'password-assign', 'slack', 'discord-webhook', 'conn-string']) ok(yml.includes(r), `settings.yaml: ${r} found`);
  ok(has(st, 'deploy/id_rsa', 'key-file') && has(st, 'deploy/id_rsa', 'private-key'), 'id_rsa: key file + private key content found');
  const notes = rulesIn(st, 'docs/NOTES.md');
  ok(notes.includes('phone-intl') && notes.includes('path-windows') && notes.includes('private-ip'), 'NOTES.md: phone + user path + home IP found', JSON.stringify(notes));
  ok(JSON.stringify(rulesIn(st, 'README.md')) === '["password-assign"]', 'README.md: only the example api_key (placeholders ignored)', JSON.stringify(st.findings.filter(f => f.file === 'README.md').map(f => f.rule + ':' + f.masked)));
  ok(!has(st, 'app.py'), 'app.py: env lookups are not flagged');
  const up = rulesIn(st, 'tools/upload.js');
  ok(JSON.stringify(up) === '["email","openai","path-windows"]', 'tools/upload.js: fake key + fake mail + fake user path found, German comments not flagged', JSON.stringify(st.findings.filter(f => f.file === 'tools/upload.js').map(f => `${f.line} ${f.rule} ${f.masked}`)));
  ok(!has(st, 'old/secrets.txt'), 'deleted file is not in the current-state scan');
  ok(st.stats.placeholders >= 3, `placeholders recognised (${st.stats.placeholders})`);
  ok(leak(st, secretValues).length === 0, 'no planted value appears unmasked in results or report', leak(st, secretValues).join(', '));
  ok(st.ai.status === 'disabled', 'AI disabled when switched off');
  const rulesOnly = st;

  console.log('\n2) Dirty repo – with git history');
  st = await scan(dirty, { history: true, ai: false });
  const hist = st.findings.filter(f => f.where === 'git history');
  ok(hist.some(f => f.file === 'old/secrets.txt' && f.rule === 'huggingface'), 'removed HF token found in history');
  ok(st.findings.some(f => f.rule === 'git-author'), 'commit author e-mail reported');
  ok(st.stats.commits === 3, `3 commits scanned (${st.stats.commits})`);
  ok(leak(st, secretValues).length === 0, 'history values masked too');

  console.log('\n3) Clean repo');
  st = await scan(clean, { history: true, ai: false }, { allowValues: [...DEFAULTS.allowValues, DOC_IP] });
  ok(st.status === 'done' && st.findings.length === 0, 'Clean – nothing found (rules + history)', st.findings.map(f => `${f.file}:${f.line} ${f.rule} ${f.masked}`).join(' | '));
  ok(buildMarkdown(st).includes('**Clean – nothing found**'), 'report says "Clean – nothing found"');
  st = await scan(clean, { history: false, ai: false });
  ok(st.findings.length === 1 && st.findings[0].rule === 'private-ip', 'without the allow-list entry the doc IP is reported (allow-list works)', st.findings.map(f => f.rule).join(','));
  st = await scan(clean, { history: false, ai: false }, { allowPaths: ['docs/'] });
  ok(st.findings.length === 0 && st.stats.allowlistedFiles === 1, 'allowed folder is skipped');

  console.log('\n4) Settings');
  ok(DEFAULTS.history === true && DEFAULTS.aiMaxChunks >= 300, 'defaults: git history on, AI deep check limit 300 requests');
  {
    const { loadSettings, DATA_DIR } = require('../src/settings');
    const file = path.join(DATA_DIR, 'settings.json');
    const before = fs.existsSync(file) ? fs.readFileSync(file) : null;
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(file, JSON.stringify({ history: false, aiMaxChunks: 80, forbiddenWords: ['keep-me'] }));
    const s1 = loadSettings();
    ok(s1.history === true && s1.aiMaxChunks === DEFAULTS.aiMaxChunks && s1.forbiddenWords[0] === 'keep-me', 'settings from the old version get the new defaults once, own entries stay');
    fs.writeFileSync(file, JSON.stringify({ ...s1, history: false }));
    ok(loadSettings().history === false, 'switching history off afterwards is kept');
    if (before) fs.writeFileSync(file, before); else fs.unlinkSync(file);
  }
  {
    const { maskValue } = require('../src/mask');
    ok(maskValue('Lena Hofmann', 'personal', 'low') === 'Lena Hofmann' && maskValue('eins zwei drei vier fünf sechs sieben acht', 'personal', 'low') === 'eins zwei drei vier fünf sechs …', 'low + no secret: first 6 words readable');
    ok(maskValue('ab3fQ9xZ81kLmN0pQz', 'entropy', 'low') !== 'ab3fQ9xZ81kLmN0pQz' && maskValue('Lena Hofmann', 'personal', 'medium') === 'L… H…', 'secrets and higher levels stay masked');
  }
  console.log('   categories off');
  st = await scan(dirty, { history: false, ai: false }, { categories: { apikeys: false, emails: false } });
  ok(!st.findings.some(f => f.category === 'apikeys' || f.category === 'emails'), 'disabled categories are not reported');

  console.log('\n5) Ollama not running');
  {
    const saved = process.env.REPO_SCANNER_OLLAMA;
    const { execFileSync } = require('child_process');
    const out = execFileSync(process.execPath, ['-e', `
      process.env.REPO_SCANNER_DATA = ${JSON.stringify(process.env.REPO_SCANNER_DATA)};
      process.env.REPO_SCANNER_OLLAMA = 'http://127.0.0.1:9';
      const { Scan } = require(${JSON.stringify(path.join(__dirname, '..', 'src', 'scan.js'))});
      const { DEFAULTS } = require(${JSON.stringify(path.join(__dirname, '..', 'src', 'settings.js'))});
      new Scan({ target: ${JSON.stringify(dirty)}, ai: true }, DEFAULTS).run().then(s => console.log(JSON.stringify({ status: s.status, ai: s.ai, n: s.findings.length })));
    `], { encoding: 'utf8' });
    const r = JSON.parse(out.trim().split('\n').pop());
    ok(r.status === 'done' && r.ai.status === 'off' && r.ai.message === 'AI check off – start Ollama / pull a model', 'rules still run, clear hint shown: "' + r.ai.message + '"');
    ok(r.n === rulesOnly.findings.filter(f => f.category !== 'custom').length, `same rule findings without Ollama (${r.n})`);
    process.env.REPO_SCANNER_OLLAMA = saved;
  }

  console.log('\n6) Read-only');
  ok(snapshot(dirty) === before.dirty && snapshot(clean) === before.clean, 'scanned repos unchanged (all files incl. .git, byte + mtime)');

  if (!args.has('--no-ai')) {
    const { running, models } = await ai.listModels();
    const model = ai.pickModel(models, '', await ai.gpuMemoryBytes()) || (models[0] && models[0].name);
    if (!running || !model) console.log('\n7) AI – skipped (Ollama not running)');
    else {
      console.log(`\n7) AI check with ${model}`);
      let t = Date.now();
      st = await scan(dirty, { history: false, ai: true, model }, { forbiddenWords: ['Hofmann'] });
      console.log(`     (${((Date.now() - t) / 1000).toFixed(0)} s, reviewed ${st.ai.reviewed}, dismissed ${st.ai.dismissed}, AI found ${st.ai.found})`);
      ok(st.ai.status === 'on', 'AI check ran', st.ai.message);
      const keysKept = ['openai', 'anthropic', 'github', 'huggingface', 'google', 'aws-id', 'stripe', 'slack', 'discord-webhook', 'private-key'].filter(r => st.findings.some(f => f.rule === r));
      ok(keysKept.length === 10, `all 10 planted keys kept as real (${keysKept.length}/10)`, 'dismissed: ' + st.dismissed.map(f => f.rule + ' ' + f.ai.reason).join(' | '));
      ok(st.dismissed.some(f => f.file === 'README.md'), 'README example api_key dismissed as example', st.findings.filter(f => f.file === 'README.md').map(f => JSON.stringify(f.ai)).join(' '));
      const aiF = st.findings.filter(f => f.source === 'ai');
      const aiList = aiF.map(f => `${f.file}:${f.line} ${f.rule} ${f.severity} ${f.masked} – ${f.ai.reason}`).join(' | ');
      ok(has(st, 'src/config.js', 'ai-name') && has(st, 'src/config.js', 'ai-address'), 'AI found the name and the address in the code comment', aiList);
      ok(aiF.every(f => f.file === 'src/config.js' && /^(First name \+ surname|Street name with house number) – /.test(f.ai.reason)), 'AI reports only concrete names/addresses, with a reason that fits the text', aiList);
      const upAI = st.findings.filter(f => f.file === 'tools/upload.js');
      ok(!upAI.some(f => f.source === 'ai') && ['openai', 'email', 'path-windows'].every(r => upAI.some(f => f.rule === r)), 'tools/upload.js with AI: key, mail and path kept, German comments not flagged', upAI.map(f => `${f.line} ${f.rule} ${f.masked} ${f.ai && f.ai.reason}`).join(' | '));
      ok(leak(st, [...secretValues, PERSON.street, `${PERSON.first} ${PERSON.last}`]).length === 0, 'AI findings masked', (() => { const v = leak(st, [...secretValues, PERSON.street, `${PERSON.first} ${PERSON.last}`]); const txt = JSON.stringify(st) + buildMarkdown(st); return v.map(x => { const i = txt.indexOf(x); return txt.slice(Math.max(0, i - 120), i + x.length + 20).replace(x, '<<' + x.slice(0, 3) + '>>'); }).join(' ## '); })());
      t = Date.now();
      st = await scan(clean, { history: true, ai: true, model }, { allowValues: [...DEFAULTS.allowValues, DOC_IP] });
      console.log(`     (${((Date.now() - t) / 1000).toFixed(0)} s)`);
      ok(st.ai.status === 'on' && st.ai.discoveryChunks > 0 && st.ai.candidates >= 2 && st.ai.candidatesChecked === st.ai.candidates, `AI really ran on the clean repo (${st.ai.candidatesChecked}/${st.ai.candidates} name candidates judged)`, st.ai.message);
      ok(st.status === 'done' && st.findings.length === 0, 'clean repo with AI: Clean – nothing found', st.findings.map(f => `${f.file}:${f.line} ${f.label} ${f.masked} ${f.ai && f.ai.reason}`).join(' | '));
    }
  }

  if (!args.has('--no-net')) {
    console.log('\n8) GitHub link');
    st = await scan('https://github.com/octocat/Hello-World', { history: true, ai: false });
    ok(st.status === 'done' && st.stats.scanned >= 1, `cloned and scanned (${st.stats.scanned} files, ${st.stats.commits} commits)`, st.error);
    const clones = path.join(process.env.REPO_SCANNER_DATA, 'clones');
    ok(st.tempRemoved === true && (!fs.existsSync(clones) || fs.readdirSync(clones).length === 0), 'temporary clone deleted');
    st = await scan('https://gitlab.com/a/b', { ai: false });
    ok(st.status === 'error' && /Only GitHub/.test(st.error), 'non-GitHub URLs are refused');
  }

  console.log('\n9) HTTP server');
  await httpTests(dirty);

  console.log(`\n${passed} passed, ${failed} failed`);
  if (!args.has('--keep')) fs.rmSync(WORK, { recursive: true, force: true });
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });

function req(port, method, p, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const data = body == null ? null : JSON.stringify(body);
    const r = http.request({ host: '127.0.0.1', port, method, path: p, headers: { ...(data ? { 'content-type': 'application/json' } : {}), ...headers } }, (res) => {
      let t = ''; res.on('data', d => { t += d; }); res.on('end', () => resolve({ code: res.statusCode, text: t, headers: res.headers }));
    });
    r.on('error', reject);
    if (data) r.write(data);
    r.end();
  });
}

async function httpTests(dirty) {
  const port = 41899;
  const srv = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], { env: { ...process.env, REPO_SCANNER_PORT: String(port) }, stdio: 'ignore', windowsHide: true });
  try {
    let up = false;
    for (let i = 0; i < 50 && !up; i++) { try { up = (await req(port, 'GET', '/')).code === 200; } catch { await new Promise(r => setTimeout(r, 100)); } }
    ok(up, 'server answers on 127.0.0.1');
    const page = await req(port, 'GET', '/');
    ok(/Repo-Scanner/.test(page.text) && /default-src 'self'/.test(page.headers['content-security-policy']), 'page loads with strict CSP');
    ok((await req(port, 'GET', '/', null, { host: 'evil.example:' + port })).code === 403, 'foreign Host header refused (DNS rebinding)');
    ok((await req(port, 'POST', '/api/scan', { target: dirty }, { origin: 'https://evil.example' })).code === 403, 'cross-site POST refused');
    ok((await req(port, 'GET', '/../package.json')).code !== 200 || !/repo-scanner/.test((await req(port, 'GET', '/../package.json')).text), 'no path traversal out of public/');
    const put = await req(port, 'PUT', '/api/settings', { forbiddenWords: ['Hofmann'], aiMaxChunks: 5 });
    ok(put.code === 200 && JSON.parse(put.text).settings.forbiddenWords[0] === 'Hofmann', 'settings saved');
    ok(fs.existsSync(path.join(process.env.REPO_SCANNER_DATA, 'settings.json')), 'settings file in data/');
    const { id } = JSON.parse((await req(port, 'POST', '/api/scan', { target: dirty, history: false, ai: false })).text);
    let st;
    for (let i = 0; i < 100; i++) { st = JSON.parse((await req(port, 'GET', `/api/scan/${id}`)).text); if (st.status !== 'running') break; await new Promise(r => setTimeout(r, 100)); }
    ok(st.status === 'done' && st.findings.length > 10, `scan via API: ${st.summary}`);
    const md = await req(port, 'GET', `/api/scan/${id}/report.md`);
    ok(md.code === 200 && /attachment/.test(md.headers['content-disposition']) && md.text.includes('## Findings'), 'Markdown export');
    // cancel
    const big = JSON.parse((await req(port, 'POST', '/api/scan', { target: path.join(__dirname, '..'), history: true, ai: false })).text);
    await req(port, 'POST', `/api/scan/${big.id}/cancel`, {});
    for (let i = 0; i < 100; i++) { st = JSON.parse((await req(port, 'GET', `/api/scan/${big.id}`)).text); if (st.status !== 'running') break; await new Promise(r => setTimeout(r, 100)); }
    ok(st.status === 'cancelled' || st.status === 'done', `scan can be cancelled (${st.status})`);
  } finally {
    srv.kill();
  }
}
