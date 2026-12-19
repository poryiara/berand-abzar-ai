#!/usr/bin/env node
/**
 * Fails if a real-looking secret is present in any project file.
 * Run locally: npm run check:secrets  (also runs in CI and as a pre-push guard).
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SKIP_DIRS = new Set(['.git', 'node_modules', 'coverage', 'data', 'logs', '.venv', '__pycache__']);
const SKIP_FILES = new Set(['.env', 'package-lock.json']);
const SKIP_EXT = new Set([
  '.jpg', '.jpeg', '.png', '.gif', '.webp', '.ico', '.woff', '.woff2', '.ttf', '.mp3', '.mp4', '.zip',
  '.pyc', '.so', '.pyd', '.whl', '.gz', '.bin',
]);

const PATTERNS = [
  { name: 'Google API key', re: /AQ\.[A-Za-z0-9._-]{25,}/g },
  { name: 'Google API key (AIza)', re: /AIza[0-9A-Za-z_-]{30,}/g },
  { name: 'GitHub token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/g },
  { name: 'GitHub fine-grained token', re: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/g },
  { name: 'Private key block', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
];

const findings = [];

function scanFile(file) {
  const ext = path.extname(file).toLowerCase();
  const base = path.basename(file);
  if (SKIP_FILES.has(base) || SKIP_EXT.has(ext)) return;
  if (/^\.env\./.test(base) && base !== '.env.example') return;
  let content;
  try {
    content = fs.readFileSync(file, 'utf8');
  } catch {
    return;
  }
  const lines = content.split(/\r?\n/);
  for (const { name, re } of PATTERNS) {
    re.lastIndex = 0;
    for (let i = 0; i < lines.length; i++) {
      re.lastIndex = 0;
      if (re.test(lines[i])) {
        findings.push({ file: path.relative(ROOT, file), line: i + 1, name });
      }
    }
  }
}

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (entry.name === '.git' || entry.name === 'node_modules') continue;
      if (SKIP_DIRS.has(entry.name)) continue;
      walk(path.join(dir, entry.name));
    } else if (entry.isFile()) {
      scanFile(path.join(dir, entry.name));
    }
  }
}

walk(ROOT);

if (findings.length) {
  console.error('Secret scan failed: possible credentials found.');
  for (const f of findings) console.error(`  ${f.file}:${f.line}  (${f.name})`);
  process.exit(1);
}
console.log('Secret scan passed: no credentials found in project files.');
