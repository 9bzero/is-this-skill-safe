import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const pkg = JSON.parse(read('package.json'));

test('Dockerfile is a small non-root image with the CLI as entrypoint', () => {
  const dockerfile = read('Dockerfile');
  assert.match(dockerfile, /^FROM node:\d+-alpine$/m);
  assert.match(dockerfile, /^USER node$/m);
  assert.doesNotMatch(dockerfile, /^USER root$/m);
  assert.match(dockerfile, /ENTRYPOINT \["node", "\/app\/src\/cli\.js"\]/);
  assert.match(dockerfile, /^COPY src \.\/src$/m);
  assert.doesNotMatch(dockerfile, /^COPY \. \.$/m);
  const ignore = read('.dockerignore');
  assert.match(ignore, /^\.git$/m);
  assert.match(ignore, /^node_modules$/m);
});

test('SKILL.md frontmatter names this package', () => {
  const skill = read('SKILL.md');
  assert.match(skill, new RegExp('^---\\nname: ' + pkg.name + '$', 'm'));
  assert.match(skill, /^description: .{20,}$/m);
});

test('distribution docs describe the Docker mount and human steps', () => {
  const doc = read('docs/DISTRIBUTION.md');
  assert.match(doc, /docker build -t is-this-skill-safe \./);
  assert.match(doc, /-v "\$PWD:\/scan:ro"/);
  assert.match(doc, /not published to any registry yet/);
  assert.match(doc, /skills\.sh/);
});

test('package files ship the distribution surface', () => {
  for (const f of ['Dockerfile', 'SKILL.md']) assert.ok(pkg.files.includes(f), f);
});

test('no server.json: this scanner is not an MCP server', () => {
  assert.equal(fs.existsSync(path.join(root, 'server.json')), false);
  assert.match(read('docs/DISTRIBUTION.md'), /Intentionally no `server\.json`/);
});
