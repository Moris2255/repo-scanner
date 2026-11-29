'use strict';
const fs = require('fs');
const path = require('path');
const { CATEGORIES } = require('./rules');

// REPO_SCANNER_DATA is only used by the tests (so they never touch your real settings).
const DATA_DIR = process.env.REPO_SCANNER_DATA ? path.resolve(process.env.REPO_SCANNER_DATA) : path.join(__dirname, '..', 'data');
const FILE = path.join(DATA_DIR, 'settings.json');

const DEFAULTS = {
  categories: Object.fromEntries(CATEGORIES.map(c => [c.id, true])),
  forbiddenWords: [],
  allowValues: ['*@users.noreply.github.com', 'noreply@*', 'no-reply@*'],
  allowPaths: [],
  skipDirs: ['node_modules', '.git', '.venv', 'venv', '__pycache__', '.next', '.nuxt', '.cache', '.gradle', '.idea', '.vs', 'coverage', '.pytest_cache', '.mypy_cache'],
  maxFileSizeKB: 1024,
  skipBinary: true,
  respectGitignore: true,
  history: true,
  ai: true,
  model: '',
  aiMaxChunks: 300,
  aiMaxReview: 300,
  maxHistoryCommits: 1000,
  recentTargets: [],
};

function strList(v, max = 500) {
  if (typeof v === 'string') v = v.split(/\r?\n/);
  if (!Array.isArray(v)) return [];
  return [...new Set(v.map(s => String(s).trim()).filter(s => s && s.length <= 300))].slice(0, max);
}
const num = (v, lo, hi, d) => { const n = Number(v); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, Math.round(n))) : d; };

function sanitize(input, base) {
  const s = { ...base };
  if (input.categories && typeof input.categories === 'object')
    for (const c of CATEGORIES) if (c.id in input.categories) s.categories = { ...s.categories, [c.id]: !!input.categories[c.id] };
  for (const k of ['forbiddenWords', 'allowValues', 'allowPaths', 'skipDirs']) if (k in input) s[k] = strList(input[k]);
  if ('recentTargets' in input) s.recentTargets = strList(input.recentTargets, 8);
  for (const k of ['skipBinary', 'respectGitignore', 'history', 'ai']) if (k in input) s[k] = !!input[k];
  if ('model' in input) s.model = String(input.model || '').slice(0, 200);
  if ('maxFileSizeKB' in input) s.maxFileSizeKB = num(input.maxFileSizeKB, 1, 512000, DEFAULTS.maxFileSizeKB);
  if ('aiMaxChunks' in input) s.aiMaxChunks = num(input.aiMaxChunks, 0, 5000, DEFAULTS.aiMaxChunks);
  if ('aiMaxReview' in input) s.aiMaxReview = num(input.aiMaxReview, 0, 10000, DEFAULTS.aiMaxReview);
  if ('maxHistoryCommits' in input) s.maxHistoryCommits = num(input.maxHistoryCommits, 1, 100000, DEFAULTS.maxHistoryCommits);
  return s;
}

// Settings saved by an older version get the new defaults once (history scan on, higher AI limit).
const SETTINGS_VERSION = 2;

function loadSettings() {
  let saved = {};
  try { saved = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch { /* first start */ }
  if (saved && typeof saved === 'object' && (saved.version || 1) < SETTINGS_VERSION) {
    delete saved.history;
    if (Number(saved.aiMaxChunks) < DEFAULTS.aiMaxChunks) delete saved.aiMaxChunks;
  }
  return { ...sanitize(saved, { ...DEFAULTS, categories: { ...DEFAULTS.categories } }), version: SETTINGS_VERSION };
}

function saveSettings(patch) {
  const next = sanitize(patch || {}, loadSettings());
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(next, null, 2));
  fs.renameSync(tmp, FILE);
  return next;
}

module.exports = { DATA_DIR, DEFAULTS, loadSettings, saveSettings, sanitize };
