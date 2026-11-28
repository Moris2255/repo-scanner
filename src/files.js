'use strict';
const fsp = require('fs').promises;
const path = require('path');
const git = require('./git');

const MAX_FILES = 200000;

function globToRegex(glob) {
  let g = glob.trim().replace(/\\/g, '/').replace(/^\.\//, '');
  const dirOnly = g.endsWith('/');
  if (dirOnly) g = g.slice(0, -1);
  const anchored = g.startsWith('/') || g.includes('/');
  g = g.replace(/^\//, '');
  let re = '';
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === '*') {
      if (g[i + 1] === '*') { re += '.*'; i++; if (g[i + 1] === '/') i++; }
      else re += '[^/]*';
    } else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  // anchored: from the root; otherwise: any path segment(s)
  const head = anchored ? '^' : '(?:^|/)';
  return new RegExp(head + re + (dirOnly ? '/' : '(?:/|$)'), 'i');
}

function makePathFilter(settings) {
  const skip = new Set((settings.skipDirs || []).map(s => s.toLowerCase()));
  const allow = (settings.allowPaths || []).map(globToRegex);
  return {
    skipDir: (name) => skip.has(name.toLowerCase()),
    skipRel: (rel) => rel.split('/').slice(0, -1).some(seg => skip.has(seg.toLowerCase())),
    allowed: (rel) => allow.some(re => re.test(rel)),
  };
}

async function walk(root, filter, signal) {
  const out = [];
  async function rec(dir, rel) {
    if (signal.aborted || out.length >= MAX_FILES) return;
    let entries;
    try { entries = await fsp.readdir(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (signal.aborted || out.length >= MAX_FILES) return;
      if (e.isSymbolicLink()) continue; // never follow links out of the project
      const r = rel ? rel + '/' + e.name : e.name;
      if (e.isDirectory()) { if (!filter.skipDir(e.name)) await rec(path.join(dir, e.name), r); }
      else if (e.isFile()) out.push(r);
    }
  }
  await rec(root, '');
  return out;
}

// Returns relative paths (forward slashes). Uses git's own file list when possible so .gitignore is respected.
async function listFiles(root, settings, signal) {
  const filter = makePathFilter(settings);
  let rels = null, gitignored = 0, usedGit = false;
  if (settings.respectGitignore && await git.isRepo(root)) {
    rels = await git.lsFiles(root, signal);
    if (rels) { usedGit = true; gitignored = await git.ignoredCount(root, signal); }
  }
  if (!rels) rels = await walk(root, filter, signal);
  rels = rels.map(r => r.replace(/\\/g, '/'));
  const files = [];
  let skippedDirs = 0, allowlisted = 0;
  for (const rel of rels.slice(0, MAX_FILES)) {
    if (rel.split('/').some(seg => seg === '..')) continue;
    if (filter.skipRel(rel)) { skippedDirs++; continue; }
    if (filter.allowed(rel)) { allowlisted++; continue; }
    files.push(rel);
  }
  return { files, usedGit, gitignored, skippedDirs, allowlisted, truncated: rels.length > MAX_FILES, filter };
}

module.exports = { listFiles, makePathFilter, globToRegex };
