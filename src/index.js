import { readdir, readFile, stat } from "node:fs/promises";
import path from "node:path";
import { combineResults, scanText } from "./core.js";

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
    results.push(scanText(text, { source }));
  }
  return combineResults(results, target);
}
