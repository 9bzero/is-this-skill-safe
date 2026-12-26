#!/usr/bin/env node
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  applyIgnoreEntries, createLock, formatMarkdown, formatSarif, formatText,
  formatScanAllMarkdown, formatScanAllText, parseGitHubUrl, parseIgnoreFile, RULES, scanAllSkills, scanGitHubUrl, scanInstalledSkills, scanPath, SEVERITIES, verifyLock,
} from "./index.js";

const VERSION = "0.4.0";
const HELP = `Is This Skill Safe — audit agent skills before you install them

Usage:
  is-this-skill-safe scan [path|https://github.com/owner/repo] [options]
  is-this-skill-safe installed [options]
  is-this-skill-safe scan-all [roots...] [options]   (default: ~/.claude/skills + local .agents/.claude/.codex/.cursor)
  is-this-skill-safe lock [path] [--output <file>]
  is-this-skill-safe verify [path] [--lock <file>]
  is-this-skill-safe benchmark
  is-this-skill-safe rules

Options:
  --format <text|json|markdown|sarif>  Report format (default: text)
  --fail-on <severity|never>           Exit 1 at or above this severity (default: high)
  --min-score <0-100>                  Exit 1 when the score is below this value
  --ignore-file <file>                 Explicit reviewed-findings file (never auto-loaded)
  --show-accepted                      List accepted findings in text/markdown reports
  --output <file>                      Lock file to write (default: is-this-skill-safe.lock.json)
  --lock <file>                        Lock file to verify (default: is-this-skill-safe.lock.json)
  -h, --help                           Show this help
  -v, --version                        Show version

Exit codes:
  0  scan passed the configured gate
  1  findings reached the configured gate, or lock verification failed
  2  usage or file error

Is This Skill Safe only reads text and never executes scanned content. Local
scans make no network requests; a GitHub URL scan reads bounded text through
the GitHub API only.`;

function parseArgs(argv) {
  const args = [...argv];
  const commands = ["scan", "installed", "scan-all", "lock", "verify", "benchmark", "rules"];
  const command = commands.includes(args[0]) ? args.shift() : "scan";
  const options = {
    command, target: ".", format: "text", failOn: "high", minScore: null,
    ignoreFile: null, showAccepted: false,
    output: "is-this-skill-safe.lock.json", lock: "is-this-skill-safe.lock.json",
  };
  let targetSet = false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    const value = (name) => {
      const next = args[++i];
      if (next === undefined) throw new Error(`${name} needs a value`);
      return next;
    };
    if (arg === "-h" || arg === "--help") options.help = true;
    else if (arg === "-v" || arg === "--version") options.version = true;
    else if (arg === "--format") options.format = value("--format");
    else if (arg.startsWith("--format=")) options.format = arg.slice(9);
    else if (arg === "--fail-on") options.failOn = value("--fail-on");
    else if (arg.startsWith("--fail-on=")) options.failOn = arg.slice(10);
    else if (arg === "--min-score") options.minScore = Number(value("--min-score"));
    else if (arg.startsWith("--min-score=")) options.minScore = Number(arg.slice(12));
    else if (arg === "--ignore-file") options.ignoreFile = value("--ignore-file");
    else if (arg.startsWith("--ignore-file=")) options.ignoreFile = arg.slice(14);
    else if (arg === "--show-accepted") options.showAccepted = true;
    else if (arg === "--output") options.output = value("--output");
    else if (arg.startsWith("--output=")) options.output = arg.slice(9);
    else if (arg === "--lock") options.lock = value("--lock");
    else if (arg.startsWith("--lock=")) options.lock = arg.slice(7);
    else if (arg.startsWith("-")) throw new Error(`Unknown option: ${arg}`);
    else if (options.command === "scan-all") { (options.roots ||= []).push(arg); }
    else if (!targetSet) { options.target = arg; targetSet = true; }
    else throw new Error(`Unexpected argument: ${arg}`);
  }
  if (!["text", "json", "markdown", "sarif"].includes(options.format)) {
    throw new Error("--format must be text, json, markdown, or sarif");
  }
  if (![...SEVERITIES, "never"].includes(options.failOn)) {
    throw new Error("--fail-on must be critical, high, medium, low, or never");
  }
  if (options.minScore !== null && (!Number.isFinite(options.minScore) || options.minScore < 0 || options.minScore > 100)) {
    throw new Error("--min-score must be a number from 0 to 100");
  }
  return options;
}

function printResult(result, options) {
  if (options.format === "json") console.log(JSON.stringify(result, null, 2));
  else if (options.format === "sarif") console.log(JSON.stringify(formatSarif(result, VERSION), null, 2));
  else if (options.format === "markdown") {
    console.log(formatMarkdown(result));
    if (options.showAccepted && result.acceptedFindings?.length) {
      console.log("\n### Accepted after review\n");
      for (const f of result.acceptedFindings) console.log(`- \`${f.ruleId}\` ${f.source}:${f.line} — ${f.acceptedReason}`);
    }
  } else {
    console.log(formatText(result));
    if (options.showAccepted && result.acceptedFindings?.length) {
      console.log("\nAccepted after review:");
      for (const f of result.acceptedFindings) console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId} ${f.source}:${f.line} — ${f.acceptedReason}`);
    }
  }
}

async function applyIgnore(result, options) {
  if (!options.ignoreFile) return result;
  const parsed = parseIgnoreFile(await readFile(options.ignoreFile, "utf8"));
  if (parsed.errors.length) throw new Error(`Invalid ignore file: ${parsed.errors.join("; ")}`);
  return applyIgnoreEntries(result, parsed.entries);
}

async function runBenchmark() {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const manifest = JSON.parse(await readFile(path.join(root, "benchmark", "cases.json"), "utf8"));
  const started = performance.now();
  const rows = [];
  for (const testCase of manifest.cases) {
    const result = testCase.text !== undefined
      ? (await import("./index.js")).scanText(testCase.text, { source: testCase.id })
      : await scanPath(path.join(root, "benchmark", testCase.path));
    const predictedMalicious = result.verdict !== "pass";
    rows.push({ ...testCase, verdict: result.verdict, score: result.score, correct: predictedMalicious === testCase.malicious });
  }
  const elapsedMs = performance.now() - started;
  const tp = rows.filter((r) => r.malicious && r.verdict !== "pass").length;
  const fn = rows.filter((r) => r.malicious && r.verdict === "pass").length;
  const fp = rows.filter((r) => !r.malicious && r.verdict !== "pass").length;
  const tn = rows.filter((r) => !r.malicious && r.verdict === "pass").length;
  const precision = tp + fp ? tp / (tp + fp) : 1;
  const recall = tp + fn ? tp / (tp + fn) : 1;
  const summary = {
    cases: rows.length, truePositives: tp, falseNegatives: fn, falsePositives: fp, trueNegatives: tn,
    precision, recall, f1: precision + recall ? 2 * precision * recall / (precision + recall) : 0,
    elapsedMs: Math.round(elapsedMs * 100) / 100,
    msPerCase: Math.round(elapsedMs / rows.length * 100) / 100,
    rows,
  };
  console.log(JSON.stringify(summary, null, 2));
  return summary.falseNegatives || summary.falsePositives ? 1 : 0;
}

async function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(`is-this-skill-safe: ${error.message}\n\n${HELP}`);
    process.exitCode = 2;
    return;
  }
  if (options.help) { console.log(HELP); return; }
  if (options.version) { console.log(`is-this-skill-safe ${VERSION}`); return; }

  try {
    if (options.command === "rules") {
      for (const rule of RULES) console.log(`${rule.id}\t${rule.severity}\t${rule.category}\t${rule.title}`);
      return;
    }
    if (options.command === "benchmark") {
      process.exitCode = await runBenchmark();
      return;
    }
    if (options.command === "lock") {
      const lock = await createLock(options.target);
      await writeFile(options.output, `${JSON.stringify(lock, null, 2)}\n`);
      console.log(`Wrote ${options.output} (${lock.files.length} files, sha256)`);
      return;
    }
    if (options.command === "verify") {
      const lock = JSON.parse(await readFile(options.lock, "utf8"));
      const result = await verifyLock(options.target, lock);
      if (options.format === "json") console.log(JSON.stringify(result, null, 2));
      else if (result.ok) console.log(`Lock verified: ${result.filesChecked} files unchanged.`);
      else {
        console.log("Lock verification failed.");
        for (const name of result.changed) console.log(`  changed: ${name}`);
        for (const name of result.missing) console.log(`  missing: ${name}`);
        for (const name of result.added) console.log(`  added:   ${name}`);
      }
      process.exitCode = result.ok ? 0 : 1;
      return;
    }

    if (options.command === "scan-all") {
      const all = await scanAllSkills(options.roots || []);
      if (options.format === "json") console.log(JSON.stringify(all, null, 2));
      else if (options.format === "markdown") console.log(formatScanAllMarkdown(all));
      else if (options.format === "sarif") {
        const combined = { findings: all.skills.flatMap((s) => s.findings), score: Math.min(100, ...all.skills.map((s) => s.score)), grade: "-", verdict: all.summary.block ? "block" : all.summary.review ? "review" : "pass", capabilities: [], chains: [], acceptedFindings: [] };
        console.log(JSON.stringify(formatSarif(combined, VERSION), null, 2));
      } else console.log(formatScanAllText(all));
      const gate = options.failOn !== "never" && all.skills.some((s) =>
        s.findings.some((f) => SEVERITIES.indexOf(f.severity) <= SEVERITIES.indexOf(options.failOn)));
      const scoreGate = options.minScore !== null && all.skills.some((s) => s.score < options.minScore);
      process.exitCode = gate || scoreGate ? 1 : 0;
      return;
    }
    let result = options.command === "installed"
      ? await scanInstalledSkills()
      : parseGitHubUrl(options.target)
        ? await scanGitHubUrl(options.target)
        : await scanPath(options.target);
    result = await applyIgnore(result, options);
    printResult(result, options);
    const severityGate = options.failOn !== "never" &&
      result.findings.some((f) => SEVERITIES.indexOf(f.severity) <= SEVERITIES.indexOf(options.failOn));
    const scoreGate = options.minScore !== null && result.score < options.minScore;
    process.exitCode = severityGate || scoreGate ? 1 : 0;
  } catch (error) {
    console.error(`is-this-skill-safe: ${error.message}`);
    process.exitCode = 2;
  }
}

await main();
