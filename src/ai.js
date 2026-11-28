'use strict';
const { spawn } = require('child_process');
// Local AI stage. Only ever talks to Ollama on 127.0.0.1 – nothing leaves the PC.
// Override only for tests, and only to another port on 127.0.0.1.
const OLLAMA = /^http:\/\/127\.0\.0\.1:\d{1,5}$/.test(process.env.REPO_SCANNER_OLLAMA || '') ? process.env.REPO_SCANNER_OLLAMA : 'http://127.0.0.1:11434';
const NUM_CTX = 4096; // prompts are kept small so the model stays on the GPU

function withTimeout(signal, ms) {
  const t = AbortSignal.timeout(ms);
  return signal ? AbortSignal.any([signal, t]) : t;
}

async function listModels(signal) {
  try {
    const r = await fetch(OLLAMA + '/api/tags', { signal: withTimeout(signal, 3000) });
    if (!r.ok) return { running: false, models: [] };
    const j = await r.json();
    const models = (j.models || [])
      .filter(m => !/embed|bert|whisper|rerank/i.test(m.name + ' ' + (m.details?.family || '')))
      .map(m => ({ name: m.name, size: m.size || 0, params: m.details?.parameter_size || '' }));
    return { running: true, models };
  } catch {
    return { running: false, models: [] };
  }
}

// Free GPU memory decides which Gemma is the default (a model that does not fit fails with "out of memory").
let vramCache;
function gpuMemoryBytes() {
  if (vramCache !== undefined) return Promise.resolve(vramCache);
  return new Promise((resolve) => {
    let out = '';
    let p;
    try { p = spawn('nvidia-smi', ['--query-gpu=memory.total', '--format=csv,noheader,nounits'], { windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] }); } catch { vramCache = 0; return resolve(0); }
    const t = setTimeout(() => { try { p.kill(); } catch { /* gone */ } }, 4000);
    p.stdout.on('data', d => { out += d; });
    p.on('error', () => { clearTimeout(t); vramCache = 0; resolve(0); });
    p.on('close', () => { clearTimeout(t); const mb = Math.max(0, ...out.split(/\s+/).map(Number).filter(Number.isFinite)); vramCache = mb * 1024 * 1024; resolve(vramCache); });
  });
}

function pickModel(models, wanted, vram = 0) {
  if (wanted && models.some(m => m.name === wanted)) return wanted;
  const gemma = models.filter(m => /gemma/i.test(m.name));
  const pool = gemma.filter(m => /gemma3/i.test(m.name)).length ? gemma.filter(m => /gemma3/i.test(m.name)) : gemma;
  if (!pool.length) return '';
  const usable = pool.filter(m => !m.size || m.size >= 1.5e9);
  const list = usable.length ? usable : pool;
  if (vram > 0) {
    const fits = list.filter(m => m.size && m.size <= vram * 0.95).sort((a, b) => (b.size - a.size) || (a.name.length - b.name.length));
    if (fits.length) return fits[0].name;
  }
  return list.slice().sort((a, b) => (a.size || 0) - (b.size || 0))[0].name;
}

async function chatJSON(model, system, user, schema, signal) {
  const body = {
    model, stream: false, format: schema, think: false, keep_alive: '5m',
    options: { temperature: 0, num_ctx: NUM_CTX },
    messages: [{ role: 'system', content: system }, { role: 'user', content: user }],
  };
  const post = () => fetch(OLLAMA + '/api/chat', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: withTimeout(signal, 240000) });
  let r = await post();
  if (!r.ok) {
    const t = await r.text();
    if (/think/i.test(t)) { delete body.think; r = await post(); }
    else throw new Error(`Ollama: ${t.slice(0, 200)}`);
    if (!r.ok) throw new Error(`Ollama: ${(await r.text()).slice(0, 200)}`);
  }
  const j = await r.json();
  const content = String(j.message?.content || '').replace(/^\s*```(?:json)?/i, '').replace(/```\s*$/, '').trim();
  return JSON.parse(content);
}

const REVIEW_SYSTEM = `You check a code project for leaked secrets and private data BEFORE it is published on GitHub.
A fast regex scanner flagged the candidates below. For EACH candidate decide:
- "real": a genuine secret, credential, token, private key, personal e-mail, phone number, user name in a path or private network detail that should not be public.
- "example": clearly NOT sensitive: a placeholder or dummy value, a documentation example, obviously made-up data, a value meant to be public (e.g. a project's public support address, a publishable key, an RFC example), or a false match (the text is not really that kind of data).
- "unsure": you cannot tell.
Rules: long, random-looking, complete values in config or code are "real" unless the text clearly marks them as an example. Do not dismiss something only because it sits in a test or demo file. Judge only from what you see.
Return one result per candidate id. "reason": at most 12 words, English.`;

const REVIEW_SCHEMA = {
  type: 'object',
  properties: { results: { type: 'array', items: { type: 'object', properties: { id: { type: 'integer' }, verdict: { type: 'string', enum: ['real', 'example', 'unsure'] }, reason: { type: 'string' } }, required: ['id', 'verdict', 'reason'] } } },
  required: ['results'],
};

const clip = (s, n = 200) => (s.length > n ? s.slice(0, n) + '…' : s);

async function review(model, items, signal) {
  const text = items.map((it, i) => {
    const ctx = it.context.map(c => `${c.n === it.line ? '>' : ' '} ${String(c.n).padStart(4)}| ${clip(c.text)}`).join('\n');
    return `### Candidate ${i}\nfile: ${it.file}${it.line ? ` (line ${it.line})` : ''}${it.where ? ` – ${it.where}` : ''}\ntype: ${it.label}\nvalue: ${clip(it.value, 200)}\ncode:\n${ctx}`;
  }).join('\n\n');
  const res = await chatJSON(model, REVIEW_SYSTEM, text, REVIEW_SCHEMA, signal);
  const out = new Map();
  for (const r of res.results || []) if (Number.isInteger(r.id) && items[r.id]) out.set(r.id, { verdict: r.verdict, reason: String(r.reason || '').slice(0, 160) });
  return out;
}

const FIND_SYSTEM = `You look for PRIVATE PERSONAL DATA in a file excerpt from a code project that is about to be published on GitHub.
Report only things a developer would NOT want to publish:
- full names of real private people (e.g. "Lisa Brandt"), home or postal addresses, private phone numbers or e-mails,
- private notes in comments or text (health, family, money, personal plans, password hints, private contacts),
- secrets or credentials that look real.
IGNORE: code identifiers, library or framework names, public figures, companies, open-source authors in license or copyright headers, obvious sample data (John Doe, Max Mustermann, Alice, Bob, example.com), and normal technical comments or TODOs.
Most files contain nothing – then return an empty list. Only report items you are confident about.
"line" is the line number shown before "|". "value" must be copied EXACTLY from that line (just the sensitive part). "reason": at most 12 words, English.`;

const FIND_SCHEMA = {
  type: 'object',
  properties: { items: { type: 'array', items: { type: 'object', properties: { line: { type: 'integer' }, value: { type: 'string' }, kind: { type: 'string', enum: ['name', 'address', 'private_note', 'contact', 'secret', 'other'] }, severity: { type: 'string', enum: ['high', 'medium', 'low'] }, reason: { type: 'string' } }, required: ['line', 'value', 'kind', 'severity', 'reason'] } } },
  required: ['items'],
};

async function discover(model, file, items, signal) {
  const text = items.map(it => `${it.n}| ${clip(it.text, 300)}`).join('\n');
  const res = await chatJSON(model, FIND_SYSTEM, `File: ${file} (only comment and text lines are shown)\n\n${text}`, FIND_SCHEMA, signal);
  return (res.items || []).filter(x => x && typeof x.value === 'string');
}

module.exports = { OLLAMA, listModels, pickModel, gpuMemoryBytes, review, discover };
