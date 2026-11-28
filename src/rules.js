'use strict';
// Fast regex stage: finds candidates line by line. Everything here is read-only text matching.

const CATEGORIES = [
  { id: 'apikeys', label: 'API keys & tokens' },
  { id: 'passwords', label: 'Passwords & credentials' },
  { id: 'privatekeys', label: 'Private keys & key files' },
  { id: 'envfiles', label: '.env files' },
  { id: 'emails', label: 'E-mail addresses' },
  { id: 'phones', label: 'Phone numbers' },
  { id: 'paths', label: 'Local user paths' },
  { id: 'ips', label: 'Home-network IPs' },
  { id: 'entropy', label: 'Random-looking strings' },
  { id: 'personal', label: 'Names, addresses, private notes (AI)' },
  { id: 'gitauthor', label: 'Git commit authors' },
];
const CATEGORY_LABEL = Object.fromEntries([...CATEGORIES, { id: 'custom', label: 'Your forbidden words' }].map(c => [c.id, c.label]));

const CODE_EXT = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.py', '.java', '.kt', '.kts', '.cs', '.go', '.rs', '.rb', '.php', '.c', '.cc', '.cpp', '.h', '.hpp', '.swift', '.dart', '.lua', '.gd', '.vue', '.svelte', '.scala', '.groovy', '.m', '.mm', '.r', '.jl', '.ex', '.exs', '.erl', '.hs', '.clj', '.fs', '.vb']);
const LOCK_FILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'npm-shrinkwrap.json', 'cargo.lock', 'poetry.lock', 'pipfile.lock', 'composer.lock', 'gemfile.lock', 'go.sum', 'packages.lock.json', 'uv.lock', 'flake.lock', 'bun.lock']);
const BINARY_EXT = new Set(['.png', '.jpg', '.jpeg', '.gif', '.bmp', '.ico', '.webp', '.avif', '.tif', '.tiff', '.psd', '.heic', '.zip', '.7z', '.rar', '.gz', '.tgz', '.bz2', '.xz', '.zst', '.tar', '.exe', '.dll', '.so', '.dylib', '.bin', '.o', '.a', '.lib', '.obj', '.pdb', '.class', '.jar', '.war', '.pyc', '.pyd', '.wasm', '.woff', '.woff2', '.ttf', '.otf', '.eot', '.mp3', '.mp4', '.m4a', '.wav', '.ogg', '.flac', '.mov', '.avi', '.mkv', '.webm', '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.sqlite', '.db', '.mdb', '.iso', '.img', '.dmg', '.msi', '.apk', '.aab', '.ipa', '.blend', '.fbx', '.glb', '.gltf', '.safetensors', '.ckpt', '.pt', '.pth', '.onnx', '.gguf', '.npy', '.npz', '.pkl', '.parquet', '.lockb', '.node', '.pck', '.res', '.p12', '.pfx', '.jks', '.keystore', '.kdbx']);
const KEYFILE_EXT = new Set(['.p12', '.pfx', '.jks', '.keystore', '.ppk', '.kdbx', '.pkcs12']);
const DISCOVERY_EXT = new Set([...CODE_EXT, '.md', '.txt', '.rst', '.adoc', '.org', '.html', '.htm', '.xml', '.json', '.yaml', '.yml', '.toml', '.ini', '.cfg', '.conf', '.env', '.properties', '.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd', '.sql', '.csv', '.tex', '.css', '.scss', '.ipynb', '']);

const ENV_FILE_RE = /^(?:\.env(?:\.[\w.-]+)?|[\w.-]+\.env|\.envrc)$/i;
const ENV_SAFE_RE = /\.(?:example|sample|template|dist|defaults?|tpl|schema|in)$/i;
const CRED_FILES = new Set(['.git-credentials', '.netrc', '_netrc', '.pgpass', '.htpasswd']);

const MAXLINE = 20000;

function fileContext(rel) {
  const base = rel.split('/').pop();
  const lower = base.toLowerCase();
  const dot = lower.lastIndexOf('.');
  const ext = dot > 0 ? lower.slice(dot) : (lower.startsWith('.env') ? '.env' : '');
  return {
    rel, base, ext,
    isCode: CODE_EXT.has(ext),
    isLock: LOCK_FILES.has(lower),
    isMin: /\.min\.(js|css)$/.test(lower) || ext === '.map',
    isSvg: ext === '.svg',
    isBinaryExt: BINARY_EXT.has(ext),
  };
}

function shannon(s) {
  const m = new Map();
  for (const c of s) m.set(c, (m.get(c) || 0) + 1);
  let e = 0;
  for (const n of m.values()) { const p = n / s.length; e -= p * Math.log2(p); }
  return e;
}

const PH_WORDS = /(your|example|sample|placeholder|dummy|changeme|change[_-]?me|replace|insert[_-]|enter[_-]|redacted|fixme|todo|lorem|fake|mock|<[^>]*>|\{\{|\$\{|\.\.\.|…|\*{3,}|x{4,}|0{6,})/i;
const TRIVIAL = new Set('true false null none nil undefined yes no on off required optional string str int integer bool boolean number any object array secret secrets password passwort pass pwd token key apikey api_key admin root test user guest default empty value'.split(' '));

function isPlaceholder(v) {
  const s = String(v);
  if (TRIVIAL.has(s.toLowerCase())) return true;
  if (PH_WORDS.test(s)) return true;
  const core = s.replace(/^[A-Za-z]{1,8}[-_]/, '');
  const uniq = new Set(core.toLowerCase()).size;
  if (core.length >= 8 ? uniq < 6 : uniq < 3) return true;
  if (/0123456789|123456789|abcdefghij/i.test(s)) return true;
  return false;
}

const tokenCheck = (v) => isPlaceholder(v) ? 'placeholder' : true;

// Specific providers first: earlier rules win when matches overlap.
const TOKEN_RULES = [
  ['anthropic', 'Anthropic API key', /\bsk-ant-[A-Za-z0-9_-]{20,}/gd],
  ['openrouter', 'OpenRouter API key', /\bsk-or-v1-[A-Za-z0-9]{32,}/gd],
  ['openai', 'OpenAI-style API key (sk-…)', /\bsk-(?!ant-|or-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/gd, (v) => (!/\d/.test(v) || isPlaceholder(v.slice(3))) ? 'placeholder' : true],
  ['github', 'GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})/gd],
  ['gitlab', 'GitLab token', /\bglpat-[A-Za-z0-9_-]{20,}/gd],
  ['huggingface', 'Hugging Face token', /\bhf_[A-Za-z0-9]{30,}/gd],
  ['google', 'Google API key', /\bAIza[0-9A-Za-z_-]{35}/gd],
  ['google-oauth', 'Google OAuth client secret', /\bGOCSPX-[A-Za-z0-9_-]{24,}/gd],
  ['aws-id', 'AWS access key ID', /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/gd],
  ['stripe', 'Stripe secret key', /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,}/gd],
  ['slack', 'Slack token', /\bxox[abposr]-[0-9A-Za-z-]{10,}/gd],
  ['slack-webhook', 'Slack webhook URL', /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9_/]{20,}/gd],
  ['discord-webhook', 'Discord webhook URL', /https:\/\/(?:canary\.|ptb\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{20,}/gd],
  ['discord-bot', 'Discord bot token', /\b[MNO][A-Za-z\d_-]{23,27}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,40}/gd],
  ['telegram', 'Telegram bot token', /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/gd],
  ['npm', 'npm token', /\bnpm_[A-Za-z0-9]{36}\b/gd],
  ['groq', 'Groq API key', /\bgsk_[A-Za-z0-9]{40,}/gd],
  ['replicate', 'Replicate token', /\br8_[A-Za-z0-9]{30,}/gd],
  ['xai', 'xAI API key', /\bxai-[A-Za-z0-9]{40,}/gd],
  ['sendgrid', 'SendGrid API key', /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{30,}/gd],
  ['twilio', 'Twilio API key', /\bSK[0-9a-fA-F]{32}\b/gd],
  ['mailgun', 'Mailgun API key', /\bkey-[0-9a-f]{32}\b/gd],
  ['jwt', 'JSON Web Token', /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/gd, null, 'medium'],
].map(([id, label, re, check, severity]) => ({ id, label, re, check: check || tokenCheck, category: 'apikeys', severity: severity || 'high' }));

const KV_RE = /(["']?)\b([A-Za-z0-9_.-]{0,40}?(?:password|passwd|passphrase|passwort|kennwort|pwd|pass|secret|api[_-]?key|apikey|access[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|token|client[_-]?secret|private[_-]?key|credentials?))\1[ \t]*(?:=|:=|:|=>)(?![=>])[ \t]*(?:(["'`])([^"'`\s]{4,200})\3|([^\s"'`,;#]{4,200}))/gid;

function kvCheck(value, m, ctx) {
  const key = m[2];
  const lk = key.toLowerCase();
  const quoted = !!m[3];
  if (lk.endsWith('pass') && key.length > 4) {
    const before = key[key.length - 5];
    const tail = key.slice(-4);
    if (!/[_.-]/.test(before) && tail !== 'Pass' && tail !== 'PASS') return false;
  }
  if (!quoted) {
    if (ctx.isCode) return false; // unquoted in code = an expression, not a literal
    if (/^[$%{<]/.test(value)) return 'placeholder'; // ${VAR}, %VAR%, <value>
    if (/^[!&*@]/.test(value) || /[()]/.test(value)) return false;
  }
  if (/^(process\.env|os\.environ|env\.|getenv|import\.meta)/i.test(value)) return false;
  if (/^https?:\/\//i.test(value)) return false;
  if (/^[.~]?[\\/]/.test(value) || /\.(pem|key|json|txt|p12|crt|pfx|yaml|yml)$/i.test(value)) return false;
  if (/^\d+$/.test(value) && value.length < 6) return false;
  const lv = value.toLowerCase();
  if (lv === lk || lk.endsWith(lv)) return 'placeholder';
  if (isPlaceholder(value)) return 'placeholder';
  return true;
}

const CONN_RE = /\b[a-z][a-z0-9+.-]{1,24}:\/\/([^\s:@\/"'`<>]{1,64}):([^\s@\/"'`<>]{3,128})@[^\s\/"'`<>:]+/gid;

const PASSWORD_RULES = [
  { id: 'password-assign', label: 'Password / secret in config', re: KV_RE, group: 0, check: kvCheck, getValue: m => m[4] ?? m[5], getSpan: m => m.indices[4] || m.indices[5] },
  { id: 'conn-string', label: 'Credentials in URL / connection string', re: CONN_RE, group: 2, check: (v) => (/^[$%{<]/.test(v) || isPlaceholder(v)) ? 'placeholder' : true },
  { id: 'bearer', label: 'Bearer token', re: /\bBearer\s+([A-Za-z0-9._~+\/-]{20,}=*)/gd, group: 1, check: tokenCheck },
  { id: 'azure-key', label: 'Azure storage account key', re: /AccountKey=([A-Za-z0-9+\/=]{60,})/gd, group: 1, check: tokenCheck },
  { id: 'aws-secret', label: 'AWS secret access key', re: /aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9\/+=]{40})/gid, group: 1, check: tokenCheck },
].map(r => ({ category: 'passwords', severity: 'high', ...r }));

const PRIVKEY_RULE = {
  id: 'private-key', label: 'Private key', category: 'privatekeys', severity: 'high',
  re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED |SSH2 )?PRIVATE KEY(?: BLOCK)?-----/gd,
  check(value, m, ctx, line) {
    const rest = line.slice(m.index + m[0].length);
    if (/^\s*(?:\\r)?(?:\\n)?[A-Za-z0-9+\/=]{30,}/.test(rest)) return true;
    const next = ((ctx.lines && ctx.lines[ctx.i + 1]) || '').trim();
    if (/^[A-Za-z0-9+\/=]{40,}$/.test(next) || /^(Proc-Type|Comment):/.test(next)) return true;
    return 'placeholder';
  },
};

const FILE_EXT_TLD = new Set('png jpg jpeg gif svg webp ico bmp js mjs ts tsx jsx css scss json md map woff woff2 ttf otf html htm xml yml yaml txt py rb go rs java kt php vue lock'.split(' '));
const PH_EMAIL_LOCAL = new Set('user username name your you yourname your.name youremail email e-mail mail someone somebody foo bar baz test tester john jane john.doe jane.doe johndoe janedoe max.mustermann maxmustermann erika.mustermann me xxx git abc example nobody anyone'.split(' '));
const PH_EMAIL_DOMAIN = /(^|\.)(example\.(com|org|net|de)|[\w-]+\.example|[\w-]+\.test|[\w-]+\.invalid|[\w-]+\.localhost|localhost|domain\.(com|tld)|yourdomain\.\w+|your-domain\.\w+|company\.com|email\.com|host\.com|server\.com)$/i;

const EMAIL_RULE = {
  id: 'email', label: 'E-mail address', category: 'emails', severity: 'medium',
  re: /(?<![A-Za-z0-9._%+\/-])([A-Za-z0-9][A-Za-z0-9._%+-]{0,63})@((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,24}))(?![A-Za-z0-9-])/gd,
  check(value, m) {
    const local = m[1].toLowerCase(), domain = m[2].toLowerCase(), tld = m[3].toLowerCase();
    if (FILE_EXT_TLD.has(tld)) return false;
    if (/@\d+x\./.test(value)) return false;
    // Cut-off GitHub noreply address ("…@users.noreply" + "github.com" split in code) – not a real domain, nothing personal.
    if (tld === 'noreply' && /(^|\.)users\.noreply$/.test(domain)) return false;
    if (PH_EMAIL_DOMAIN.test(domain) || PH_EMAIL_LOCAL.has(local)) return 'placeholder';
    return true;
  },
};

function phoneCheck(value, m, ctx, line) {
  const digits = value.replace(/\D/g, '');
  if (digits.length < 8 || digits.length > 15) return false;
  if (/(\d)\1{5,}/.test(digits) || /123456|234567|345678|987654/.test(digits)) return 'placeholder';
  if (/^\+?1\D*\(?\d{3}\)?\D*555/.test(value)) return 'placeholder';
  if (/\d+\s*,\s*\d+\s*,\s*\d+/.test(line) && !/tel|phone|fon|mobil|handy|call|kontakt|contact/i.test(line)) return false;
  return true;
}
const skipNoisy = (ctx) => ctx.isLock || ctx.isMin || ctx.isSvg;

const PHONE_RULES = [
  { id: 'phone-intl', label: 'Phone number', re: /(?<![\w+\/.-])\+[1-9]\d{0,2}(?:[ .\-\/]?\(?\d{1,5}\)?){2,6}(?![\w.\/-]*\d)/gd },
  { id: 'phone-national', label: 'Phone number', re: /(?<![\w+\/.:-])\(?0[1-9]\d{1,4}\)?[ \/-]\d{3,}(?:[ -]\d{2,}){0,3}(?![\w.\/:-])/gd },
].map(r => ({ category: 'phones', severity: 'medium', check: phoneCheck, skip: skipNoisy, ...r }));

const GENERIC_USERS = new Set('public default default user all users shared guest user users username name you yourname your_name your-name yourusername me xxx runner vscode codespace codespaces node ubuntu vagrant ec2-user app admin administrator docker jenkins circleci travis build buildbot appveyor runneradmin'.split(' '));
function pathCheck(value, m) {
  const name = m[1];
  if (GENERIC_USERS.has(name.toLowerCase()) || /^[%$<{*.~]/.test(name) || /^(your|my)[_-]?(user)?[_-]?name$/i.test(name) || /^x+$/i.test(name)) return 'placeholder';
  return true;
}
const PATH_RULES = [
  { id: 'path-windows', re: /\b[A-Za-z]:(?:\\\\|\\|\/)(?:Users|Dokumente und Einstellungen|Documents and Settings)(?:\\\\|\\|\/)([^\\\/\s"'`<>|:*?;,()\[\]{}]+)/gid },
  { id: 'path-unix', re: /(?<![\w.~-])\/(?:Users|home)\/([^\\\/\s"'`<>|:*?;,()\[\]{}]+)/gd },
].map(r => ({ label: 'Local user path', category: 'paths', severity: 'medium', check: pathCheck, ...r }));

const IP_RULE = {
  id: 'private-ip', label: 'Home-network IP address', category: 'ips', severity: 'low', skip: skipNoisy,
  re: /(?<![\w.])((?:10|172|192|100)\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\w.]*\d)/gd, group: 1,
  check(value, m, ctx, line) {
    const o = value.split('.').map(Number);
    if (o.some(n => n > 255)) return false;
    const priv = o[0] === 10 || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) || (o[0] === 192 && o[1] === 168) || (o[0] === 100 && o[1] >= 64 && o[1] <= 127);
    if (!priv) return false;
    if (o[3] === 0 || o[3] === 255) return false;
    if (line.slice(m.indices[1][1]).startsWith('/')) return false; // CIDR
    return true;
  },
};

const ENTROPY_RULE = {
  id: 'entropy', label: 'Random-looking string (possible secret)', category: 'entropy', severity: 'low',
  skip: (ctx) => skipNoisy(ctx),
  re: /(?:["'`]|[=:][ \t]*)([A-Za-z0-9+\/_-]{24,256}={0,2})(?![A-Za-z0-9+\/_=-])/gd, group: 1,
  check(value, m, ctx, line) {
    if (line.length > 2000) return false;
    if (!/[a-z]/.test(value) || !/[A-Z]/.test(value) || !/\d/.test(value)) return false;
    if (/^[0-9a-f-]+$/i.test(value)) return false;
    if ((value.match(/\//g) || []).length >= 2) return false;
    if (/base64,|integrity|sha\d{1,3}|checksum|\bhash\b|nonce|sourceMappingURL/i.test(line)) return false;
    if (/^[A-Za-z]+(?:[A-Z][a-z0-9]+){3,}$/.test(value)) return false; // camelCaseIdentifier
    const thr = value.length < 32 ? 4.0 : 4.3;
    if (shannon(value) < thr) return false;
    if (isPlaceholder(value)) return 'placeholder';
    const sev = /key|secret|token|pass|auth|cred|bearer|signature/i.test(line) ? 'medium' : 'low';
    return { severity: sev };
  },
};

function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

function createEngine(settings) {
  const cats = settings.categories || {};
  const list = [];
  const custom = (settings.forbiddenWords || []).map(w => String(w).trim()).filter(w => w.length >= 2);
  if (cats.apikeys) list.push(...TOKEN_RULES);
  if (cats.passwords) list.push(...PASSWORD_RULES);
  if (cats.privatekeys) list.push(PRIVKEY_RULE);
  if (cats.emails) list.push(EMAIL_RULE);
  if (cats.paths) list.push(...PATH_RULES);
  if (cats.phones) list.push(...PHONE_RULES);
  if (cats.ips) list.push(IP_RULE);
  if (cats.entropy) list.push(ENTROPY_RULE);
  // Last: if a richer rule (e-mail, path …) already covers the word, that finding is shown instead.
  for (const w of custom) list.push({ id: 'custom', label: 'Forbidden word', category: 'custom', severity: 'high', re: new RegExp(escapeRe(w), 'gid'), check: () => true });
  const stats = { placeholders: 0 };

  function scanLine(rawLine, ctx) {
    const line = rawLine.length > MAXLINE ? rawLine.slice(0, MAXLINE) : rawLine;
    const hits = [];
    const taken = [];
    for (const r of list) {
      if (r.skip && r.skip(ctx)) continue;
      r.re.lastIndex = 0;
      let m;
      while ((m = r.re.exec(line))) {
        if (!m[0]) { r.re.lastIndex++; continue; }
        const value = r.getValue ? r.getValue(m) : m[r.group || 0];
        const span = r.getSpan ? r.getSpan(m) : m.indices[r.group || 0];
        if (!value || !span) continue;
        const [s, e] = span;
        if (taken.some(t => s < t[1] && e > t[0])) continue;
        const res = r.check ? r.check(value, m, ctx, line) : tokenCheck(value);
        if (!res) continue;
        taken.push([s, e]);
        if (res === 'placeholder') { stats.placeholders++; continue; }
        hits.push({ rule: r.id, label: r.label, category: r.category, severity: (res && res.severity) || r.severity, value, start: s, end: e });
      }
    }
    return hits;
  }

  function scanPath(rel) {
    const ctx = fileContext(rel);
    const lower = ctx.base.toLowerCase();
    const hits = [];
    if (cats.envfiles && ENV_FILE_RE.test(ctx.base) && !ENV_SAFE_RE.test(ctx.base))
      hits.push({ rule: 'env-file', label: '.env file', category: 'envfiles', severity: 'high', value: ctx.base, note: 'Environment files usually hold secrets – keep them out of the repo (.gitignore).' });
    if (cats.privatekeys && (/^id_(rsa|dsa|ecdsa|ed25519)(_sk)?$/.test(lower) || KEYFILE_EXT.has(ctx.ext)))
      hits.push({ rule: 'key-file', label: 'Private key / keystore file', category: 'privatekeys', severity: 'high', value: ctx.base, note: 'Key files should never be committed.' });
    if (cats.passwords && CRED_FILES.has(lower))
      hits.push({ rule: 'cred-file', label: 'Credentials file', category: 'passwords', severity: 'high', value: ctx.base, note: 'This file type stores logins in plain text.' });
    for (const w of custom) {
      const i = rel.toLowerCase().indexOf(w.toLowerCase());
      if (i >= 0) hits.push({ rule: 'custom', label: 'Forbidden word in file name', category: 'custom', severity: 'high', value: rel.slice(i, i + w.length) });
    }
    return hits;
  }

  return { scanLine, scanPath, stats, hasCustom: custom.length > 0 };
}

module.exports = { CATEGORIES, CATEGORY_LABEL, DISCOVERY_EXT, fileContext, createEngine, isPlaceholder, shannon, escapeRe };
