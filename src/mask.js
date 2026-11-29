'use strict';
// Values are never shown in full – not in the UI, not in the report.

const PREFIX_RE = /^(sk-ant-(?:api\d\d-|admin\d\d-)?|sk-or-v1-|sk-proj-|sk-svcacct-|sk-|gh[pousr]_|github_pat_|glpat-|hf_|AIza|GOCSPX-|AKIA|ASIA|xox[a-z]-|[sr]k_(?:live|test)_|npm_|gsk_|r8_|xai-|SG\.|eyJ|key-|https:\/\/hooks\.slack\.com\/services\/|https:\/\/(?:canary\.|ptb\.)?discord(?:app)?\.com\/api\/webhooks\/)/;

function maskPlain(v) {
  const s = String(v);
  if (s.length >= 16) return s.slice(0, 3) + '…' + s.slice(-4);
  if (s.length >= 8) return s.slice(0, 2) + '…' + s.slice(-2);
  if (s.length >= 3) return s.slice(0, 1) + '…';
  return '…';
}

function maskWords(v) {
  return String(v).split(/(\s+)/).map(w => /^\s+$/.test(w) || !w ? w : w.slice(0, 1) + '…').join('');
}

function maskEmail(v) {
  const s = String(v);
  const at = s.lastIndexOf('@');
  if (at < 1) return maskPlain(s);
  const local = s.slice(0, at);
  return local.slice(0, 1) + '…' + (local.length > 3 ? local.slice(-1) : '') + s.slice(at);
}

// Low-severity findings that are not secrets (a home-network IP, a name the AI is unsure about) stay readable:
// the first ~6 words, so you can judge them at a glance. Keys, passwords and the like are always masked.
const SECRET_CATS = new Set(['apikeys', 'passwords', 'privatekeys', 'entropy', 'custom', 'gitauthor']);

function readable(v) {
  const words = String(v).trim().split(/\s+/);
  const out = words.slice(0, 6).join(' ').slice(0, 80);
  return out + (words.length > 6 || out.length < words.slice(0, 6).join(' ').length ? ' …' : '');
}

function maskValue(value, category, severity) {
  const v = String(value || '');
  if (severity === 'low' && !SECRET_CATS.has(category)) return readable(v);
  switch (category) {
    case 'envfiles':
      return v; // just the file name
    case 'privatekeys':
      return v.startsWith('-----') || !/[\\/]/.test(v) ? v : maskPlain(v);
    case 'emails':
      return maskEmail(v);
    case 'paths': {
      const m = v.match(/^(.*?(?:Users|home|Settings)(?:\\\\|\\|\/))([^\\/]+)/i);
      return m ? m[1] + m[2].slice(0, 1) + '…' : maskPlain(v);
    }
    case 'phones':
      return v.length > 6 ? v.slice(0, 4) + '…' + v.slice(-2) : '…';
    case 'ips': {
      const o = v.split('.');
      return o.length === 4 ? `${o[0]}.${o[1]}.x.x` : maskPlain(v);
    }
    case 'personal':
      return /\s/.test(v.trim()) ? maskWords(v) : maskPlain(v);
    case 'gitauthor':
      return v.includes('@') ? maskEmail(v) : maskWords(v);
    case 'custom':
      return v.length > 2 ? v.slice(0, 1) + '…' + v.slice(-1) : '…';
    default: {
      const p = v.match(PREFIX_RE);
      if (p && v.length > p[0].length + 6) return p[0] + '…' + v.slice(-4);
      return maskPlain(v);
    }
  }
}

// Replace every hit span in a line with its masked value and cut a window around the first hit.
function maskLine(line, hits, width = 180) {
  const spans = hits.filter(h => h.start != null).sort((a, b) => a.start - b.start);
  let out = '';
  let pos = 0;
  let firstAt = -1;
  for (const h of spans) {
    if (h.start < pos) continue;
    out += line.slice(pos, h.start);
    if (firstAt < 0) firstAt = out.length;
    out += maskValue(line.slice(h.start, h.end), h.category, h.severity);
    pos = h.end;
  }
  out += line.slice(pos);
  out = out.replace(/\t/g, '  ');
  const lead = out.length - out.trimStart().length;
  out = out.trim();
  firstAt = Math.max(0, firstAt - lead);
  if (out.length <= width) return out;
  const start = Math.max(0, Math.min(firstAt - 50, out.length - width));
  return (start > 0 ? '…' : '') + out.slice(start, start + width) + (start + width < out.length ? '…' : '');
}

module.exports = { maskValue, maskLine, maskPlain, SECRET_CATS };
