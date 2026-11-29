'use strict';
// Markdown export. Contains masked values only.

function summaryText(st) {
  const n = st.findings.length;
  const files = new Set(st.findings.map(f => f.file)).size;
  if (st.status === 'error') return 'Scan failed';
  const base = n === 0 ? 'Clean – nothing found' : `${n} problem${n === 1 ? '' : 's'} in ${files} file${files === 1 ? '' : 's'}`;
  return st.status === 'cancelled' ? `Scan cancelled – ${base.toLowerCase()} so far` : base;
}

const esc = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
const code = (s) => (s ? '`' + String(s).replace(/`/g, 'ˋ') + '`' : '');

function where(f) {
  let w = f.file + (f.line ? `:${f.line}` : '');
  if (f.commit) w += ` @ ${f.commit}`;
  return w;
}

function aiLine(st) {
  const a = st.ai;
  if (a.status === 'on') return `on (${a.model}) – reviewed ${a.reviewed} values, dismissed ${a.dismissed} as examples, judged ${a.candidatesChecked}/${a.candidates} name/address candidates in ${a.discoveryFilesTotal} text files, found ${a.found}`;
  return a.message || 'off';
}

function buildMarkdown(st) {
  const L = [];
  const date = new Date(st.finishedAt || Date.now()).toISOString().replace('T', ' ').slice(0, 16);
  L.push(`# Repo-Scanner report – ${st.name || st.target}`, '');
  L.push(`**${summaryText(st)}**`, '');
  L.push(`- Target: ${code(st.type === 'github' ? st.root : st.name)}`);
  L.push(`- Date: ${date} UTC`);
  L.push(`- Files scanned: ${st.stats.scanned} of ${st.stats.files} (${st.stats.binary} binary, ${st.stats.tooLarge} too large${st.stats.gitignored ? `, ${st.stats.gitignored} ignored via .gitignore` : ''})`);
  L.push(`- Git history: ${st.options.history ? `${st.stats.commits} commits` : 'not scanned'}`);
  L.push(`- AI check: ${aiLine(st)}`);
  if (st.stats.placeholders) L.push(`- Placeholders / examples ignored by the rules: ${st.stats.placeholders}`);
  if (st.error) L.push(`- Error: ${st.error}`);
  L.push('');
  if (st.findings.length) {
    L.push('## Findings', '');
    L.push('| Severity | Where | Category | Type | Value (masked) | Why |', '|---|---|---|---|---|---|');
    for (const f of st.findings) {
      const why = [f.ai && f.ai.reason, f.note].filter(Boolean).join(' – ');
      L.push(`| ${f.severity} | ${esc(where(f))} | ${esc(f.categoryLabel)} | ${esc(f.label)} | ${code(esc(f.masked))} | ${esc(why)} |`);
    }
    L.push('');
  }
  if (st.dismissed.length) {
    L.push('## Dismissed by the AI (looked like examples)', '');
    for (const f of st.dismissed) L.push(`- ${esc(where(f))} – ${esc(f.label)} ${code(esc(f.masked))}: ${esc(f.ai && f.ai.reason)}`);
    L.push('');
  }
  if (st.notes.length) {
    L.push('## Notes', '');
    for (const n of st.notes) L.push(`- ${n}`);
    L.push('');
  }
  L.push('_Read-only scan – nothing in the project was changed. Values are masked._', '');
  return L.join('\n');
}

module.exports = { buildMarkdown, summaryText };
