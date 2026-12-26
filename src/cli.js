#!/usr/bin/env node
import { formatMarkdown, formatText, scanPath, SEVERITIES } from "./index.js";

const HELP = `SkillShield — scan agent skills before you install them

Usage:
  skillshield scan [path] [options]
  skillshield [path] [options]

Options:
  --format <text|json|markdown>  Report format (default: text)
  --fail-on <severity|never>     Exit 1 at or above this severity (default: high)
  --min-score <0-100>            Exit 1 when the score is below this value
  -h, --help                     Show this help
  -v, --version                  Show version

Exit codes:
  0  scan passed the configured gate
  1  findings reached the configured gate
  2  usage or file error

SkillShield only reads text. It never executes scanned content and never
makes network requests.`;

function parseArgs(argv) {
  const args = [...argv];
  if (args[0] === "scan") args.shift();
  const options = { target: ".", format: "text", failOn: "high", minScore: null };
  let targetSet = false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === "-h" || arg === "--help") options.help = true;
    else if (arg === "-v" || arg === "--version") options.version = true;
    else if (arg === "--format") options.format = args[++i];
    else if (arg.startsWith("--format=")) options.format = arg.slice(9);
    else if (arg === "--fail-on") options.failOn = args[++i];
    else if (arg.startsWith("--fail-on=")) options.failOn = arg.slice(10);
    else if (arg === "--min-score") options.minScore = Number(args[++i]);
    else if (arg.startsWith("--min-score=")) options.minScore = Number(arg.slice(12));
    else if (arg.startsWith("-")) throw new Error(`Unknown option: ${arg}`);
    else if (!targetSet) { options.target = arg; targetSet = true; }
    else throw new Error(`Unexpected argument: ${arg}`);
  }
  if (!["text", "json", "markdown"].includes(options.format)) {
    throw new Error("--format must be text, json, or markdown");
  }
  if (![...SEVERITIES, "never"].includes(options.failOn)) {
    throw new Error("--fail-on must be critical, high, medium, low, or never");
  }
  if (options.minScore !== null && (!Number.isFinite(options.minScore) || options.minScore < 0 || options.minScore > 100)) {
    throw new Error("--min-score must be a number from 0 to 100");
  }
  return options;
}

async function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(`skillshield: ${error.message}\n\n${HELP}`);
    process.exitCode = 2;
    return;
  }
  if (options.help) { console.log(HELP); return; }
  if (options.version) { console.log("skillshield 0.1.0"); return; }

  let result;
  try {
    result = await scanPath(options.target);
  } catch (error) {
    console.error(`skillshield: cannot scan ${options.target}: ${error.message}`);
    process.exitCode = 2;
    return;
  }

  if (options.format === "json") console.log(JSON.stringify(result, null, 2));
  else if (options.format === "markdown") console.log(formatMarkdown(result));
  else console.log(formatText(result));

  const severityGate = options.failOn !== "never" &&
    result.findings.some((f) => SEVERITIES.indexOf(f.severity) <= SEVERITIES.indexOf(options.failOn));
  const scoreGate = options.minScore !== null && result.score < options.minScore;
  process.exitCode = severityGate || scoreGate ? 1 : 0;
}

await main();
