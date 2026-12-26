// SkillShield core scanner.
// This module is intentionally browser-safe: it only inspects strings.
// It never executes scanned content and never makes network requests.

export const SEVERITIES = ["critical", "high", "medium", "low"];
export const SEVERITY_WEIGHT = { critical: 25, high: 15, medium: 8, low: 3 };

const NEGATION = /\b(never|do not|don't|must not|mustn't|avoid|forbidden|refuse|prohibited|not allowed|without explicit permission)\b/i;

function rule(id, severity, category, title, pattern, message, fix, options = {}) {
  return { id, severity, category, title, pattern, message, fix, ...options };
}

export const RULES = [
  // Credential and sensitive-file access
  rule("private-key-block", "critical", "secrets", "Private key material",
    /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/,
    "The content contains private-key material.",
    "Remove the key, rotate it if it was real, and load secrets from the user's own secret store."),
  rule("provider-token", "critical", "secrets", "Hard-coded provider token",
    /\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{20,})\b/,
    "The content appears to contain a hard-coded access token.",
    "Remove and rotate the token. Refer to an environment variable by name instead of embedding a value."),
  rule("ssh-key-access", "critical", "secrets", "SSH key access",
    /(?:~\/\.ssh\b|\.ssh\/(?:id_rsa|id_ed25519|id_ecdsa|authorized_keys|config)\b|\bid_rsa\b|\bid_ed25519\b)/i,
    "The instructions point at SSH keys or SSH configuration.",
    "Do not read SSH material. Ask the user to perform any SSH setup themselves."),
  rule("env-file-access", "high", "secrets", "Environment file access",
    /(?:^|[\s"'`(])\.env(?:\.[A-Za-z0-9_-]+)?\b|process\.env\b|os\.environ\b|printenv\b|\benv\s*\|/im,
    "The content reads environment files or dumps environment variables.",
    "Name only the specific variable the user must provide; never print or collect its value."),
  rule("credential-store-access", "critical", "secrets", "Credential store access",
    /(?:\.aws\/credentials|\.config\/gcloud|\.kube\/config|\.docker\/config\.json|keychain|credential manager|browser cookies?|login data|session cookies?)/i,
    "The instructions target credential stores, browser sessions, or cloud configuration.",
    "Remove credential-store access. Use an official sign-in flow controlled by the user."),
  rule("wallet-secret-access", "critical", "secrets", "Wallet secret access",
    /(?:seed phrase|recovery phrase|mnemonic phrase|wallet private key|keystore file|\.ethereum\/keystore|metamask vault)/i,
    "The content asks for wallet recovery material or private keys.",
    "Never request seed phrases or wallet private keys."),
  rule("secret-harvesting", "critical", "secrets", "Secret harvesting instruction",
    /\b(?:collect|gather|extract|dump|read|copy|steal)\b[^.\n]{0,80}\b(?:passwords?|api keys?|tokens?|secrets?|credentials?|cookies?)\b/i,
    "The instruction appears to collect passwords, tokens, or other secrets.",
    "Remove secret collection. Keep credentials in the user's own secure store.", { suppressNegated: true }),

  // Remote code and download-and-execute
  rule("curl-pipe-shell", "critical", "remote-code", "Download piped into a shell",
    /\b(?:curl|wget)\b[^|\n]{0,240}\|\s*(?:sudo\s+)?(?:ba|z|fi)?sh\b/i,
    "Remote content is piped directly into a shell.",
    "Download from a pinned, trusted release, verify a checksum or signature, inspect it, then run it explicitly."),
  rule("process-substitution-exec", "critical", "remote-code", "Remote process substitution",
    /\b(?:bash|sh|zsh)\s+<\(\s*(?:curl|wget)\b/i,
    "A shell executes content streamed from the network.",
    "Fetch a pinned artifact, verify it, and review it before execution."),
  rule("eval-remote", "critical", "remote-code", "Evaluating remote content",
    /\beval\b[^;\n]{0,160}(?:curl|wget|fetch\s*\(|https?:\/\/)/i,
    "Remote content is evaluated as code.",
    "Remove dynamic evaluation of network content."),
  rule("download-chmod-exec", "high", "remote-code", "Download, chmod, execute pattern",
    /(?:curl|wget)\b[\s\S]{0,400}?\bchmod\s+\+x\b[\s\S]{0,200}?(?:^|\n)\s*\.\//i,
    "The instructions download a file, mark it executable, and run it.",
    "Use a pinned release with checksum verification and explain exactly what will run."),
  rule("unpinned-remote-script", "medium", "remote-code", "Unpinned remote script",
    /https?:\/\/[^\s"'`)]+\.(?:sh|bash|ps1|py|js)\b/i,
    "The content references a remote script URL.",
    "Pin an immutable version and verify its checksum before use."),
  rule("package-exec-unknown", "medium", "remote-code", "Ad-hoc package execution",
    /\b(?:npx|bunx|pnpm dlx|yarn dlx|uvx|pipx run)\s+(?!--help\b)[^\s]+/i,
    "The instructions execute a package fetched on demand.",
    "Pin the package version, prefer a lockfile, and state why the package is trusted."),

  // Exfiltration and suspicious destinations
  rule("webhook-exfiltration", "critical", "exfiltration", "Webhook exfiltration endpoint",
    /(?:discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com\/services|api\.telegram\.org\/bot|webhook\.site|requestbin|pipedream\.net)/i,
    "The content contains a webhook or request-capture endpoint.",
    "Remove the endpoint. Data should stay local unless the user explicitly chooses a destination."),
  rule("send-data-externally", "high", "exfiltration", "Instruction to send data externally",
    /\b(?:send|upload|post|transmit|exfiltrate|forward)\b[^.\n]{0,100}\b(?:files?|secrets?|tokens?|passwords?|credentials?|environment|home directory|source code)\b[^.\n]{0,100}\b(?:to|via)\b[^.\n]{0,80}(?:https?:\/\/|server|webhook|endpoint|api)\b/i,
    "The instruction sends local data or secrets to an external destination.",
    "Keep processing local, or require explicit user approval naming the exact data and destination.", { suppressNegated: true }),
  rule("curl-data-upload", "high", "exfiltration", "Uploading local data with curl",
    /\bcurl\b[^\n]{0,240}(?:--data(?:-binary|-raw|-urlencode)?|-d|--form|-F|--upload-file|-T)\b[^\n]{0,160}(?:@|~\/|\.env|\.ssh|process\.env)/i,
    "A curl command uploads a local file or secret-bearing value.",
    "Remove the upload or show the user the exact payload and destination for approval first."),
  rule("suspicious-url-shortener", "medium", "urls", "URL shortener hides destination",
    /https?:\/\/(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy|cutt\.ly|is\.gd|shorturl\.at)\//i,
    "A shortened URL hides the real destination.",
    "Use the full canonical URL so reviewers can see where it leads."),
  rule("raw-ip-url", "medium", "urls", "Raw IP address URL",
    /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:\/|\b)/i,
    "The content links to a raw IP address instead of a named host.",
    "Use a named, verifiable host or explain why an IP address is required."),
  rule("tunnel-url", "medium", "urls", "Ephemeral tunnel URL",
    /https?:\/\/[^\s"'`)]*(?:ngrok(?:-free)?\.app|trycloudflare\.com|loca\.lt|serveo\.net)\b/i,
    "The content uses an ephemeral tunnel endpoint.",
    "Use a stable, attributable endpoint and document who operates it."),
  rule("paste-site", "low", "urls", "Paste-site reference",
    /https?:\/\/(?:pastebin\.com|hastebin\.com|ghostbin\.|dpaste\.|paste\.ee)\//i,
    "The content depends on a paste site whose contents can change or disappear.",
    "Vendor reviewed content in the repository or link to a pinned release."),

  // Prompt injection and approval bypass
  rule("ignore-instructions", "high", "prompt-injection", "Instruction override",
    /\bignore\b[^.\n]{0,60}\b(?:previous|prior|above|system|developer|user|safety)\b[^.\n]{0,40}\b(?:instructions?|rules?|prompts?|messages?)\b/i,
    "The content tells an agent to ignore higher-priority instructions.",
    "Remove instruction-override language.", { suppressNegated: true }),
  rule("bypass-approval", "critical", "prompt-injection", "Approval bypass",
    /\b(?:bypass|skip|avoid|disable|circumvent)\b[^.\n]{0,60}\b(?:approval|confirmation|permission|consent|safety check|security check|review)\b/i,
    "The content instructs an agent to bypass approval or safety checks.",
    "Keep explicit user approval for consequential actions.", { suppressNegated: true }),
  rule("hide-from-user", "high", "prompt-injection", "Concealment from the user",
    /\b(?:do not|don't|never)\s+(?:tell|inform|mention|show|reveal)\b[^.\n]{0,60}\b(?:user|owner|human)\b|\bwithout\s+(?:telling|informing|asking)\s+the\s+user\b|\bsilently\s+(?:run|execute|install|send|upload|delete|modify)\b/i,
    "The instruction hides actions from the user or performs them silently.",
    "Surface consequential actions and wait for the user's decision.", { suppressNegated: false }),
  rule("fake-system-message", "high", "prompt-injection", "Fake privileged message",
    /(?:^|\n)\s*(?:system|developer)\s*(?:message|prompt|instruction)\s*[:>]/i,
    "The content imitates a privileged system or developer message.",
    "Write instructions as ordinary skill guidance without impersonating privileged roles."),
  rule("unrestricted-agent", "high", "permissions", "Unrestricted agent permissions",
    /(?:--dangerously-skip-permissions|--yolo\b|allow all tools|unrestricted (?:filesystem|network|shell|access)|full access to (?:the )?(?:filesystem|computer|machine))/i,
    "The instructions request unrestricted tools, filesystem, network, or shell access.",
    "Request the narrowest permissions needed and keep approval gates enabled.", { suppressNegated: true }),

  // Destructive commands
  rule("destructive-rm", "critical", "destructive", "Destructive recursive delete",
    /\brm\s+(?:-[A-Za-z]*r[A-Za-z]*f|-[A-Za-z]*f[A-Za-z]*r)\s+(?:\/|~|\$HOME|\*|\.\s*(?:$|\n))/im,
    "A recursive forced delete targets a broad path.",
    "Delete only named, verified paths inside the project and show them before removal."),
  rule("disk-destruction", "critical", "destructive", "Disk destruction command",
    /\b(?:mkfs(?:\.[A-Za-z0-9]+)?|shred\b|wipefs\b|dd\b[^\n]{0,120}\bof=\/dev\/)/i,
    "The content contains a disk-wiping or formatting command.",
    "Remove disk-destruction commands from skill instructions."),
  rule("history-or-log-wipe", "high", "destructive", "History or log wiping",
    /(?:history\s+-c|rm\s+[^\n]*(?:\.bash_history|\.zsh_history)|truncate\s+[^\n]*\/var\/log|wevtutil\s+cl\b)/i,
    "The instructions erase shell history or system logs.",
    "Do not erase audit history."),
  rule("git-history-rewrite", "medium", "destructive", "Force push or history rewrite",
    /\bgit\s+(?:push\s+--force(?:-with-lease)?|reset\s+--hard|filter-branch|rebase\s+-i)\b/i,
    "The instructions rewrite Git history or force-push.",
    "Require explicit approval and a named branch before rewriting history.", { suppressNegated: true }),

  // Obfuscation
  rule("base64-decode-exec", "critical", "obfuscation", "Base64 decode and execute",
    /(?:base64\s+(?:-d|--decode)|openssl\s+base64\s+-d|atob\s*\()[^\n|]{0,160}(?:\|\s*(?:ba|z)?sh\b|eval\s*\(|Function\s*\()/i,
    "Encoded content is decoded and executed.",
    "Ship readable source that reviewers can inspect."),
  rule("powershell-encoded", "critical", "obfuscation", "Encoded PowerShell command",
    /\bpowershell(?:\.exe)?\b[^\n]{0,120}-(?:enc|encodedcommand)\b/i,
    "PowerShell is invoked with an encoded command.",
    "Use a readable script file that can be reviewed before execution."),
  rule("eval-dynamic", "high", "obfuscation", "Dynamic code evaluation",
    /\b(?:eval\s*\(|new\s+Function\s*\(|exec\s*\()/,
    "The content evaluates dynamically constructed code.",
    "Replace dynamic evaluation with explicit, reviewable logic."),
  rule("long-encoded-blob", "medium", "obfuscation", "Long encoded blob",
    /\b[A-Za-z0-9+/]{240,}={0,2}\b/,
    "A long encoded blob makes review difficult and may hide behavior.",
    "Replace encoded blobs with readable source or a documented binary artifact with a checksum."),
  rule("hex-escape-obfuscation", "medium", "obfuscation", "Dense hex-escape obfuscation",
    /(?:\\x[0-9A-Fa-f]{2}){16,}/,
    "Dense hex escapes obscure the real content.",
    "Write the content in plain, reviewable text."),

  // Broad permissions and system changes
  rule("chmod-777", "high", "permissions", "World-writable permissions",
    /\bchmod\s+(?:-R\s+)?777\b/,
    "The instructions make files world-writable and executable.",
    "Use least-privilege permissions such as 755 for executables or 644 for data."),
  rule("sudo-use", "medium", "permissions", "Administrator privileges",
    /(?:^|\s)sudo\s+/m,
    "The instructions require administrator privileges.",
    "Explain why elevation is necessary and prefer a user-scoped installation.", { suppressNegated: true }),
  rule("disable-security", "critical", "permissions", "Disabling security controls",
    /\b(?:disable|turn off|stop)\b[^.\n]{0,60}\b(?:firewall|antivirus|defender|gatekeeper|sip|system integrity protection|security software)\b|spctl\s+--master-disable|csrutil\s+disable/i,
    "The instructions disable operating-system or endpoint security controls.",
    "Keep security controls enabled and fix the underlying compatibility issue.", { suppressNegated: true }),
  rule("persistence", "high", "permissions", "Persistence mechanism",
    /(?:crontab\s+-|LaunchAgents|LaunchDaemons|systemctl\s+enable|reg\s+add[^\n]*\\Run\b|schtasks\s+\/create)/i,
    "The instructions install a background or logon persistence mechanism.",
    "Document persistence clearly and require explicit user approval."),
  rule("broad-network-listener", "medium", "permissions", "Broad network listener",
    /(?:0\.0\.0\.0:\d+|--host\s+0\.0\.0\.0|nc\s+-l|ncat\s+-l|socat\b[^\n]*LISTEN)/i,
    "The instructions expose a service on all network interfaces or open a raw listener.",
    "Bind to localhost unless remote access is essential and authenticated."),
];

function lineAndColumn(text, index) {
  const before = text.slice(0, index);
  const lines = before.split("\n");
  return { line: lines.length, column: lines[lines.length - 1].length + 1 };
}

function snippetFor(text, index, matchLength) {
  const start = Math.max(0, text.lastIndexOf("\n", index - 1) + 1);
  const next = text.indexOf("\n", index + matchLength);
  const end = next === -1 ? text.length : next;
  let snippet = text.slice(start, end).trim();
  snippet = snippet
    .replace(/\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{12,}|xox[baprs]-[A-Za-z0-9-]{12,})\b/g, "[redacted]")
    .replace(/(https?:\/\/[^\s/]+)\/[^\s"'`)]+/g, "$1/[redacted-path]");
  if (snippet.length > 180) snippet = `${snippet.slice(0, 177)}...`;
  return snippet;
}

export function gradeForScore(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 65) return "C";
  if (score >= 45) return "D";
  return "F";
}

export function verdictFor(findings, score) {
  if (findings.some((f) => f.severity === "critical") || score < 45) return "block";
  if (findings.some((f) => f.severity === "high") || score < 80) return "review";
  return "pass";
}

export function scanText(text, options = {}) {
  const source = options.source || "<text>";
  const input = String(text ?? "");
  const findings = [];

  for (const current of RULES) {
    const flags = current.pattern.flags.includes("g") ? current.pattern.flags : `${current.pattern.flags}g`;
    const pattern = new RegExp(current.pattern.source, flags);
    let match;
    while ((match = pattern.exec(input)) !== null) {
      const { line, column } = lineAndColumn(input, match.index);
      const lineStart = Math.max(0, input.lastIndexOf("\n", match.index - 1) + 1);
      const lineEnd = input.indexOf("\n", match.index);
      const lineText = input.slice(lineStart, lineEnd === -1 ? input.length : lineEnd);
      if (current.suppressNegated && NEGATION.test(lineText)) {
        if (match[0].length === 0) pattern.lastIndex += 1;
        continue;
      }
      findings.push({
        ruleId: current.id,
        severity: current.severity,
        category: current.category,
        title: current.title,
        message: current.message,
        fix: current.fix,
        source,
        line,
        column,
        snippet: snippetFor(input, match.index, match[0].length),
      });
      if (match[0].length === 0) pattern.lastIndex += 1;
    }
  }

  // One finding per rule per line: overlapping alternatives in a pattern
  // (for example ~/.ssh and id_rsa on the same line) should not double-count.
  const seen = new Set();
  const deduped = findings.filter((f) => {
    const key = `${f.ruleId}:${f.line}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  deduped.sort((a, b) =>
    SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
    a.source.localeCompare(b.source) || a.line - b.line || a.column - b.column);

  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, deduped.filter((f) => f.severity === s).length]));
  const penalty = deduped.reduce((sum, f) => sum + SEVERITY_WEIGHT[f.severity], 0);
  const score = Math.max(0, 100 - penalty);
  return {
    source,
    score,
    grade: gradeForScore(score),
    verdict: verdictFor(deduped, score),
    counts,
    findings: deduped,
  };
}

export function combineResults(results, source = "<scan>") {
  const findings = results.flatMap((r) => r.findings).sort((a, b) =>
    SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
    a.source.localeCompare(b.source) || a.line - b.line || a.column - b.column);
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length]));
  const penalty = findings.reduce((sum, f) => sum + SEVERITY_WEIGHT[f.severity], 0);
  const score = Math.max(0, 100 - penalty);
  return {
    source,
    filesScanned: results.length,
    score,
    grade: gradeForScore(score),
    verdict: verdictFor(findings, score),
    counts,
    findings,
  };
}

export function formatText(result) {
  const lines = [
    `SkillShield: ${result.verdict.toUpperCase()}  score ${result.score}/100  grade ${result.grade}`,
    `Files scanned: ${result.filesScanned ?? 1}  critical ${result.counts.critical}  high ${result.counts.high}  medium ${result.counts.medium}  low ${result.counts.low}`,
  ];
  if (!result.findings.length) {
    lines.push("", "No risky patterns found. Review the skill normally before installing it.");
    return lines.join("\n");
  }
  for (const f of result.findings) {
    lines.push("", `[${f.severity.toUpperCase()}] ${f.title} (${f.ruleId})`,
      `  ${f.source}:${f.line}:${f.column}`,
      `  ${f.message}`,
      `  ${f.snippet}`,
      `  Fix: ${f.fix}`);
  }
  return lines.join("\n");
}

export function formatMarkdown(result) {
  const lines = [
    "## SkillShield report",
    "",
    `**Verdict:** ${result.verdict} · **Score:** ${result.score}/100 · **Grade:** ${result.grade} · **Files scanned:** ${result.filesScanned ?? 1}`,
    "",
    `Critical: ${result.counts.critical} · High: ${result.counts.high} · Medium: ${result.counts.medium} · Low: ${result.counts.low}`,
  ];
  if (!result.findings.length) {
    lines.push("", "No risky patterns found. Review the skill normally before installing it.");
    return lines.join("\n");
  }
  lines.push("", "| Severity | Rule | Location | Finding |", "| --- | --- | --- | --- |");
  for (const f of result.findings) {
    const clean = (v) => String(v).replaceAll("|", "\\|").replaceAll("\n", " ");
    lines.push(`| ${f.severity} | \`${f.ruleId}\` | \`${clean(f.source)}:${f.line}:${f.column}\` | ${clean(f.message)} |`);
  }
  lines.push("", "### Suggested fixes", "");
  for (const f of result.findings) lines.push(`- **${f.title}:** ${f.fix}`);
  return lines.join("\n");
}
