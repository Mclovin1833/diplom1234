import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));

const skippedDirectories = new Set([
  '.git',
  'node_modules',
  'dist',
  'coverage',
  'tmp',
]);

const textExtensions = new Set([
  '.css',
  '.html',
  '.js',
  '.json',
  '.jsx',
  '.md',
  '.mjs',
  '.prisma',
  '.sql',
  '.svg',
  '.ts',
  '.tsx',
  '.txt',
  '.yml',
  '.yaml',
]);

const CYRILLIC = /[\u0400-\u04FF]/;

function collectTextFiles(directory) {
  const files = [];

  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!skippedDirectories.has(entry.name)) {
        files.push(...collectTextFiles(join(directory, entry.name)));
      }

      continue;
    }

    if (!entry.isFile() || !textExtensions.has(entry.name.slice(entry.name.lastIndexOf('.')))) {
      continue;
    }

    const path = join(directory, entry.name);

    if (statSync(path).size > 1_000_000) {
      continue;
    }

    files.push(path);
  }

  return files;
}

function read(relativePath) {
  return readFileSync(join(repoRoot, relativePath), 'utf8');
}

test('repository text contains no Cyrillic characters', () => {
  const offenders = [];

  for (const path of collectTextFiles(repoRoot)) {
    const content = readFileSync(path, 'utf8');

    if (CYRILLIC.test(content)) {
      offenders.push(relative(repoRoot, path));
    }
  }

  assert.deepEqual(offenders, []);
});

test('document language and validation messages are English', () => {
  const index = read('index.html');
  assert.match(index, /<html lang="en-US">/);

  const main = read('src/main.tsx');
  assert.match(main, /installEnglishValidationMessages/);

  const validation = read('src/lib/english-validation.ts');
  assert.match(validation, /document\.documentElement\.lang = 'en-US'/);
  assert.match(validation, /Enter a valid email address\./);
});

test('native date inputs are replaced by the English date picker', () => {
  for (const path of collectTextFiles(join(repoRoot, 'src'))) {
    assert.equal(
      /type="date"/.test(readFileSync(path, 'utf8')),
      false,
      relative(repoRoot, path),
    );
  }

  const dateField = read('src/components/DateField.tsx');
  assert.match(dateField, /new Intl\.DateTimeFormat\('en-US'/);
  assert.match(dateField, /lang="en-US"/);
  assert.match(dateField, /Previous month/);
  assert.match(dateField, /Next month/);

  const events = read('src/pages/SecurityEventsPage.tsx');
  assert.match(events, /import \{ DateField \}/);
  assert.match(events, /<DateField\s+label="From"/);
  assert.match(events, /<DateField\s+label="To"/);
  assert.match(events, /eventTypeOptions\.map/);
  assert.match(events, /All event types/);

  const research = read('src/pages/ResearchDashboardPage.tsx');
  assert.match(research, /<DateField label="From"/);
  assert.match(research, /<DateField label="To"/);
  assert.match(research, /new Intl\.DateTimeFormat\('en-US'/);
});

test('research timestamps and CSV use en-US UTC formatting', () => {
  const csv = read('server/research/csv.js');
  assert.match(csv, /new Intl\.DateTimeFormat\('en-US'/);
  assert.match(csv, /timeZone: 'UTC'/);
  assert.match(csv, /UTC/);

  const charts = read('src/components/ResearchCharts.tsx');
  assert.match(charts, /new Intl\.DateTimeFormat\('en-US'/);

  const page = read('src/pages/ResearchDashboardPage.tsx');
  assert.match(page, /new Intl\.DateTimeFormat\('en-US'/);
  assert.equal(/toLocale(Date|Time)?String\(\)/.test(page), false);
});
