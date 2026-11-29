'use strict';
// Builds two throw-away git repos for the tests:
//  dirty/ – deliberately planted FAKE secrets and personal data (random values, made-up person)
//  clean/ – normal project code with only placeholders and examples
// The fake values are generated at runtime, so this source file itself contains no secret-looking strings.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { isPlaceholder } = require('../src/rules');

const B62 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
function rnd(n, alphabet = B62) {
  for (;;) {
    const bytes = crypto.randomBytes(n);
    let s = '';
    for (const b of bytes) s += alphabet[b % alphabet.length];
    if (/^\d+$/.test(alphabet)) { if (!/(\d)|123|234|345|456|567|678|789/.test(s)) return s; continue; }
    if (!isPlaceholder(s) && /\d/.test(s) && /[A-Za-z]/.test(s)) return s;
  }
}
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const b64line = () => rnd(70, B62 + '+/');

// A made-up person for the dirty repo.
const PERSON = { first: 'Lena', last: 'Hofmann', email: ['lena', 'hofmann84'].join('.') + '@' + 'gmx.de', street: 'Lindenstraße 14', city: '79098 Freiburg', user: 'lhofmann' };
const NOREPLY = '1234567+devbot@users.noreply.github.com';
const DOC_IP = ['192', '168', '1', '20'].join('.');

function write(root, rel, text) {
  const p = path.join(root, ...rel.split('/'));
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, text);
}

function git(root, args, author) {
  const env = { ...process.env, GIT_AUTHOR_NAME: author.name, GIT_AUTHOR_EMAIL: author.email, GIT_COMMITTER_NAME: author.name, GIT_COMMITTER_EMAIL: author.email };
  execFileSync('git', ['-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false', ...args], { cwd: root, env, stdio: 'pipe' });
}

function buildDirty(root) {
  fs.mkdirSync(root, { recursive: true });
  const author = { name: `${PERSON.first} ${PERSON.last}`, email: PERSON.email };
  git(root, ['init', '-q', '-b', 'main'], author);
  // commit 1: a secret that is removed again later (history only)
  const oldHf = 'hf_' + rnd(34);
  write(root, 'old/secrets.txt', `HF_TOKEN=${oldHf}\n`);
  write(root, 'app.py', 'import os\n\npassword = os.environ["DB_PASSWORD"]\ntoken = get_token()\n');
  git(root, ['add', '-A'], author);
  git(root, ['commit', '-q', '-m', 'first version'], author);
  git(root, ['rm', '-q', 'old/secrets.txt'], author);
  git(root, ['commit', '-q', '-m', 'remove secrets file'], author);

  const sep = '\\';
  const secrets = {
    openai: 'sk-proj-' + rnd(48),
    anthropic: 'sk-ant-api03-' + rnd(93),
    github: 'ghp_' + rnd(36),
    huggingface: 'hf_' + rnd(34),
    google: 'AIza' + rnd(35),
    aws: 'AKIA' + rnd(16, UPPER),
    stripe: 'sk_live_' + rnd(24),
    slack: `xoxb-${rnd(11, '0123456789')}-${rnd(12, '0123456789')}-${rnd(24)}`,
    discord: `https://discord.com/api/webhooks/${rnd(18, '0123456789')}/${rnd(68)}`,
    dbPassword: rnd(10) + '-!',
    smtpPassword: rnd(12),
    uploadKey: 'sk-proj-' + rnd(48),
  };
  // Values are glued together at runtime so the scanner's own source stays clean when it scans itself.
  const phone = ['+49', '176', '4823', '9915'].join(' ');
  const homeIp = ['192', '168', '178', '34'].join('.');
  write(root, 'src/config.js', [
    '// API configuration',
    `const OPENAI_KEY = "${secrets.openai}";`,
    `const anthropicKey = '${secrets.anthropic}';`,
    `module.exports = { github: "${secrets.github}", hf: "${secrets.huggingface}", google: "${secrets.google}", aws: "${secrets.aws}" };`,
    `// Note to self: ${PERSON.first} ${PERSON.last}'s new address is ${PERSON.street}, ${PERSON.city} – call her about the birthday party.`,
    '',
  ].join('\n'));
  write(root, '.env', `STRIPE_SECRET_KEY=${secrets.stripe}\nDB_PASSWORD=${secrets.dbPassword}\n`);
  write(root, 'config/settings.yaml', [
    'smtp:',
    '  host: mail.posteo.de',
    `  user: ${PERSON.email}`,
    `  password: "${secrets.smtpPassword}"`,
    `slack_token: ${secrets.slack}`,
    `webhook: ${secrets.discord}`,
    `database_url: postgres://shop:${rnd(16)}@db.internal:5432/app`,
    '',
  ].join('\n'));
  write(root, 'deploy/id_rsa', ['-----BEGIN OPENSSH PRIVATE KEY-----', b64line(), b64line(), b64line(), b64line(), '-----END OPENSSH PRIVATE KEY-----', ''].join('\n'));
  write(root, 'docs/NOTES.md', [
    '# Notes',
    `Call me at ${phone} if the build breaks.`,
    `My local checkout: C:${sep}Users${sep}${PERSON.user}${sep}Projects${sep}shop`,
    `Printer at ${homeIp}`,
    '',
  ].join('\n'));
  // Real hits between harmless German comments and UI texts: only the key, the mail and the user path may be reported.
  write(root, 'tools/upload.js', [
    '// Lädt die Datei hoch und zeigt danach eine Meldung im Fenster',
    '// Wenn der Server nicht antwortet, nach 5 Sekunden nochmal versuchen',
    `const UPLOAD_KEY = "${secrets.uploadKey}";`,
    `const KONTAKT = "${['max.weber', 'web.de'].join('@')}"; // Fragen zum Upload`,
    `const ORDNER = 'C:${sep}${sep}Users${sep}${sep}Max${sep}${sep}Documents${sep}${sep}upload';`,
    '/* Neue Version prüfen, dann Fenster schließen und Einstellungen speichern */',
    'function hochladen(datei) {',
    '  // Fortschritt anzeigen – bei großen Dateien dauert das etwas länger',
    "  zeige('Datei wird hochgeladen …');",
    "  zeige('Fertig! Alles gespeichert. Du kannst das Fenster jetzt schließen.');",
    '}',
    '',
  ].join('\n'));
  write(root, 'README.md', [
    '# Shop',
    'Set your key: `OPENAI_API_KEY=sk-your-key-here`',
    'Contact: user@example.com',
    `Install to C:${sep}Users${sep}<name>${sep}shop`,
    'Allowed network: 192.168.0.0/16',
    'password: ${DB_PASSWORD}',
    "For example, set `api_key: '" + 'abc123def456ghi789' + "'` in your config.",
    '',
  ].join('\n'));
  git(root, ['add', '-A'], author);
  git(root, ['commit', '-q', '-m', 'add shop config'], author);
  return { secrets, oldHf, person: PERSON };
}

function buildClean(root) {
  fs.mkdirSync(root, { recursive: true });
  const author = { name: 'devbot', email: NOREPLY };
  git(root, ['init', '-q', '-b', 'main'], author);
  const sep = '\\';
  write(root, 'package.json', JSON.stringify({ name: 'todo-app', version: '1.2.0', scripts: { start: 'node index.js' }, dependencies: { express: '^4.19.2' } }, null, 2) + '\n');
  write(root, 'package-lock.json', JSON.stringify({ name: 'todo-app', lockfileVersion: 3, packages: { 'node_modules/express': { version: '4.19.2', resolved: 'https://registry.npmjs.org/express/-/express-4.19.2.tgz', integrity: 'sha512-' + rnd(86, B62 + '+/') + '==' } } }, null, 2) + '\n');
  write(root, 'index.js', [
    "const express = require('express');",
    "const { randomUUID } = require('crypto');",
    'const app = express();',
    'const apiKey = process.env.OPENAI_API_KEY; // set in .env',
    "const password = req.body.password;",
    "const cfg = { token: token, secret: process.env.SECRET };",
    "const ID = 'a3f1c2d4-5b6e-4f70-8a9b-0c1d2e3f4a5b';",
    "const COMMIT = '9fceb02d0ae598e95dc970b74767f19372d61af8';",
    "const LOGO = 'data:image/png;base64," + rnd(120, B62 + '+/') + "';",
    "const PUBLIC_DIR = 'C:" + sep + sep + 'Users' + sep + sep + 'Public' + sep + sep + "todo';",
    "app.get('/users/:id', (req, res) => res.json({ id: randomUUID() }));",
    "app.listen(3000, '127.0.0.1');",
    '',
  ].join('\n'));
  write(root, '.env.example', 'OPENAI_API_KEY=sk-your-key-here\nDB_PASSWORD=changeme\nSECRET=<your-secret>\n');
  write(root, 'config.yaml', 'database:\n  host: localhost\n  user: app\n  password: ${DB_PASSWORD}\nlog_level: info\n');
  write(root, 'README.md', [
    '# Todo app',
    'A tiny todo list. Questions? Mail support@example.com.',
    '',
    '1. Copy `.env.example` to `.env` and put your key there.',
    '2. Run `npm start` and open http://localhost:3000',
    '',
    'Tested on Node 20.11.1 and Windows 11 (build 26100.1742).',
    '',
  ].join('\n'));
  write(root, 'docs/setup.md', '# Phone test\nOpen http://' + DOC_IP + ':3000 on your phone (replace with your PC address).\n');
  // German comments and UI texts, a public figure and sample data – nothing of this is personal data.
  write(root, 'src/ui.js', [
    '// Einstellungen laden und das Fenster neu zeichnen',
    '// Sortierung nach dem Algorithmus von Donald Knuth (TAOCP Band 3)',
    "const BEISPIEL = 'Max Mustermann, Musterstraße 1, 12345 Musterstadt';",
    '/* Beim Start den Ordner anlegen, falls er fehlt – sonst Fehlermeldung zeigen */',
    "const TEXTE = { speichern: 'Speichern', fertig: 'Alles erledigt – du kannst das Fenster schließen.', fehler: 'Ups, da ging etwas schief. Bitte nochmal versuchen.' };",
    '// Feiertage: Tag der Deutschen Einheit, Martin Luther King Day (USA)',
    "// Neue Version gefunden? Dann Hinweis unten rechts anzeigen und nach dem Neustart fragen",
    '',
  ].join('\n'));
  write(root, 'public/style.css', 'body { color: #222; background: url("data:image/svg+xml;base64,' + rnd(80, B62 + '+/') + '"); }\n');
  write(root, '.gitignore', 'node_modules/\n.env\n');
  git(root, ['add', '-A'], author);
  git(root, ['commit', '-q', '-m', 'Initial todo app'], author);
  write(root, 'CHANGELOG.md', '# Changelog\n\n## 1.2.0\n- Faster list rendering\n');
  git(root, ['add', '-A'], author);
  git(root, ['commit', '-q', '-m', 'Add changelog'], author);
}

module.exports = { buildDirty, buildClean, PERSON, NOREPLY, DOC_IP };
