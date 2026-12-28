"use strict";
// Is This Skill Safe — VS Code extension (prepared for the Marketplace,
// not published yet; see docs/DISTRIBUTION.md).
// Runs the is-this-skill-safe CLI on SKILL.md / instruction files and
// surfaces findings as editor diagnostics. Everything runs locally:
// either a local checkout (isThisSkillSafe.cliPath) or `npx`.
const vscode = require("vscode");
const { execFile } = require("node:child_process");
const path = require("node:path");

const SEVERITY = {
  critical: vscode.DiagnosticSeverity.Error,
  high: vscode.DiagnosticSeverity.Error,
  medium: vscode.DiagnosticSeverity.Warning,
  low: vscode.DiagnosticSeverity.Information,
};

function isSkillFile(document) {
  const base = path.basename(document.fileName);
  return /^(SKILL|AGENTS|CLAUDE|GEMINI)\.md$/i.test(base) ||
    /\.skill\.md$/i.test(base);
}

function cliInvocation(target) {
  const configured = vscode.workspace
    .getConfiguration("isThisSkillSafe")
    .get("cliPath");
  const args = ["scan", target, "--format", "json", "--fail-on", "never"];
  if (configured) return { command: process.execPath, args: [configured, ...args] };
  // execFile cannot launch the npx shell shim on Windows; use npx.cmd.
  const npx = process.platform === "win32" ? "npx.cmd" : "npx";
  return { command: npx, args: ["--yes", "is-this-skill-safe", ...args] };
}

function runScan(target) {
  return new Promise((resolve, reject) => {
    const { command, args } = cliInvocation(target);
    execFile(command, args, { timeout: 60000, maxBuffer: 16 * 1024 * 1024 },
      (error, stdout) => {
        if (error && !stdout) return reject(error);
        try {
          resolve(JSON.parse(stdout));
        } catch (parseError) {
          reject(parseError);
        }
      });
  });
}

function findingsOf(report) {
  if (Array.isArray(report.findings)) return report.findings;
  if (Array.isArray(report.results)) {
    return report.results.flatMap((r) => r.findings || []);
  }
  return [];
}

async function scanDocument(document, diagnostics) {
  const report = await runScan(document.fileName);
  const items = findingsOf(report).map((finding) => {
    const line = Math.max(0, (finding.line || 1) - 1);
    const column = Math.max(0, (finding.column || 1) - 1);
    const range = new vscode.Range(line, column, line, column + 1);
    const diagnostic = new vscode.Diagnostic(
      range,
      `${finding.title || finding.ruleId}: ${finding.message || ""}`.trim(),
      SEVERITY[finding.severity] ?? vscode.DiagnosticSeverity.Warning,
    );
    diagnostic.source = "is-this-skill-safe";
    diagnostic.code = finding.ruleId;
    return diagnostic;
  });
  diagnostics.set(document.uri, items);
  return items.length;
}

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection(
    "is-this-skill-safe",
  );
  context.subscriptions.push(diagnostics);

  context.subscriptions.push(
    vscode.commands.registerCommand("isThisSkillSafe.scanFile", async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) return;
      try {
        const count = await scanDocument(editor.document, diagnostics);
        vscode.window.showInformationMessage(
          count === 0
            ? "Is This Skill Safe: no findings."
            : `Is This Skill Safe: ${count} finding(s).`,
        );
      } catch (error) {
        vscode.window.showErrorMessage(
          `Is This Skill Safe scan failed: ${error.message}`,
        );
      }
    }),
    vscode.commands.registerCommand(
      "isThisSkillSafe.scanWorkspace",
      async () => {
        const files = await vscode.workspace.findFiles(
          "**/{SKILL,AGENTS,CLAUDE,GEMINI}.md",
          "**/node_modules/**",
        );
        let total = 0;
        for (const uri of files) {
          const document = await vscode.workspace.openTextDocument(uri);
          total += await scanDocument(document, diagnostics).catch(() => 0);
        }
        vscode.window.showInformationMessage(
          `Is This Skill Safe: scanned ${files.length} file(s), ${total} finding(s).`,
        );
      },
    ),
    vscode.workspace.onDidSaveTextDocument(async (document) => {
      const enabled = vscode.workspace
        .getConfiguration("isThisSkillSafe")
        .get("scanOnSave");
      if (enabled && isSkillFile(document)) {
        await scanDocument(document, diagnostics).catch(() => {});
      }
    }),
  );
}

function deactivate() {}

module.exports = { activate, deactivate };
