import { createHash } from "node:crypto";
import { readdir, readFile, stat } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { combineResults, scanMcpText, scanText } from "./core.js";

export * from "./core.js";

const TEXT_EXTENSIONS = new Set([
  ".md", ".markdown", ".txt", ".json", ".jsonl", ".yml", ".yaml", ".toml",
  ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rb", ".sh", ".bash",
  ".zsh", ".ps1", ".bat", ".cmd", ".html", ".xml", ".ini", ".cfg",
]);
const SKIPPED_DIRS = new Set([".git", "node_modules", "dist", "build", "coverage", ".next", ".turbo"]);
const MAX_FILE_BYTES = 1024 * 1024;

async function collectFiles(target) {
  const info = await stat(target);
  if (info.isFile()) return [target];
  if (!info.isDirectory()) return [];
  const files = [];
  async function walk(dir) {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIPPED_DIRS.has(entry.name)) await walk(full);
      } else if (entry.isFile() && TEXT_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
        files.push(full);
      }
    }
  }
  await walk(target);
  return files;
}

/**
 * Scan a file or directory without executing anything in it.
 * Binary files and files over 1 MiB are skipped when scanning a directory;
 * an explicitly named file is always read as UTF-8 text.
 */
export async function scanPath(target, options = {}) {
  const root = path.resolve(target);
  const files = await collectFiles(root);
  const results = [];
  for (const file of files) {
    const info = await stat(file);
    if (files.length > 1 && info.size > MAX_FILE_BYTES) continue;
    const text = await readFile(file, "utf8");
    const source = options.relative === false ? file : path.relative(process.cwd(), file) || path.basename(file);
    const mcp = /\.jsonl?$/i.test(file) ? scanMcpText(text, { source }) : null;
    results.push(mcp || scanText(text, { source }));
  }
  return combineResults(results, target);
}

const INSTALLED_SKILL_DIRS = [
  [".agents", "skills"],
  [".claude", "skills"],
  [".codex", "skills"],
  [".cursor", "skills"],
  [".config", "agents", "skills"],
];

async function findSkillFiles(dir, depth = 0, found = []) {
  if (depth > 4) return found;
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return found;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory() && !SKIPPED_DIRS.has(entry.name)) await findSkillFiles(full, depth + 1, found);
    else if (entry.isFile() && entry.name === "SKILL.md") found.push(full);
  }
  return found;
}

/** Discover locally installed skills in the conventional agent skill folders. */
export async function discoverInstalledSkills(options = {}) {
  const home = options.home || os.homedir();
  const cwd = options.cwd || process.cwd();
  const roots = [
    ...INSTALLED_SKILL_DIRS.map((parts) => path.join(home, ...parts)),
    path.join(cwd, ".agents", "skills"),
    path.join(cwd, ".claude", "skills"),
    path.join(cwd, ".codex", "skills"),
    path.join(cwd, ".cursor", "skills"),
  ];
  const uniqueRoots = [...new Set(roots)];
  const files = [];
  for (const root of uniqueRoots) files.push(...await findSkillFiles(root));
  return [...new Set(files)].sort();
}

export async function scanInstalledSkills(options = {}) {
  const files = await discoverInstalledSkills(options);
  const results = [];
  for (const file of files) {
    results.push(scanText(await readFile(file, "utf8"), { source: file }));
  }
  return { ...combineResults(results, "<installed-skills>"), skillFiles: files };
}

async function hashFiles(target) {
  const root = path.resolve(target);
  const files = await collectFiles(root);
  const entries = [];
  for (const file of files.sort()) {
    const content = await readFile(file);
    entries.push({
      path: path.relative(root, file) || path.basename(file),
      sha256: createHash("sha256").update(content).digest("hex"),
      bytes: content.length,
    });
  }
  return entries;
}

/** Create a deterministic SHA-256 lock for the text files in a skill. */
export async function createLock(target) {
  return {
    format: "is-this-skill-safe-lock",
    version: 1,
    algorithm: "sha256",
    files: await hashFiles(target),
  };
}

export async function verifyLock(target, lock) {
  if (!lock || lock.format !== "is-this-skill-safe-lock" || !Array.isArray(lock.files)) {
    throw new Error("Invalid is-this-skill-safe lock file");
  }
  const current = await hashFiles(target);
  const expected = new Map(lock.files.map((f) => [f.path, f]));
  const actual = new Map(current.map((f) => [f.path, f]));
  const missing = [...expected.keys()].filter((name) => !actual.has(name)).sort();
  const added = [...actual.keys()].filter((name) => !expected.has(name)).sort();
  const changed = [...expected.keys()]
    .filter((name) => actual.has(name) && actual.get(name).sha256 !== expected.get(name).sha256)
    .sort();
  return { ok: !missing.length && !added.length && !changed.length, missing, added, changed, filesChecked: current.length };
}
