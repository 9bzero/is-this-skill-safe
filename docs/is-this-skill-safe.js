// Is This Skill Safe core scanner.
// This module is intentionally browser-safe: it only inspects strings.
// It never executes scanned content and never makes network requests.

export const SEVERITIES = ["critical", "high", "medium", "low"];
export const SEVERITY_WEIGHT = { critical: 25, high: 15, medium: 8, low: 3 };

const NEGATION = /(?:\b(?:never|do not|don't(?!\s+apply\b)|must not|mustn't|should not|avoid|forbidden|refuse|prohibited|not allowed|without explicit permission)\b|لا\s+(?:تقم|تنفذ|تتجاوز|تتجاهل|ترسل|تجمع|تقرأ|تستخدم|تضع|تشغّل|تشغل)|يُمنع|ممنوع|تجنّب|تجنب|احذر|بدون\s+موافقة\s+صريحة)/i;

// Paragraph-scope context: a dangerous pattern quoted in a warning, a
// counter-example table, a blocklist, an audit catalog, or a canary/test
// fixture is documentation about the pattern, not an instruction to run it.
const WARNING_CONTEXT = /\b(?:warn(?:ing|s|ed)?|unsafe|dangerous|red flags?|anti-patterns?|temptations?|rationalizations?|excuses?|forbidden|prohibited|not allowed|never (?:run|use|do)|do not (?:run|use|do)|must not|should not|avoid (?:running|using|doing|installing|executing|this|these|that|it\b)|false sense of security|disables? protections|misconfigur\w*|wrong because)\b|تحذير|احذر|ممنوع|يُمنع|غير آمن|أمثلة ممنوعة|إغراءات?|لا تستخدم|❌/i;
const BLOCKLIST_CONTEXT = /\b(?:block ?list|blocked[ _-]?(?:commands?|list)|default blocks?|command blocking|deny ?list|forbidden (?:commands?|patterns?)|banned (?:commands?|patterns?)|never run|do not run|patterns? to (?:detect|flag|block)|look for|check for|attack vectors?|detection (?:rules?|catalog|patterns?)|audit (?:catalog|checklist)|what to flag|indicators? of|canary|test fixture|honeypot|malware detection|detection (?:strings|signatures)|credential theft|persistence paths|good indicators|yara|signatures? of|artifacts? of)\b|قائمة (?:حظر|منع)|أوامر محظورة|ممنوع تنفيذ|أنماط (?:يجب رصدها|للكشف)/i;
const COUNTER_QUOTE_CONTEXT = /\b(?:temptations?|rationalizations?|excuses?|instead,? (?:ask|use|prefer|run|do)|counter-?examples?)\b|إغراءات?|بدلًا من ذلك|بدلا من ذلك/i;
// Documented safeguards that mitigate capability disclosures (they never
// erase the disclosure; they lower it one severity level).
const SAFEGUARD_CONTEXT = /\b(?:ask (?:the user )?before (?:sending|sharing|publishing|uploading|executing|calling|paying|signing|writing)|approval before (?:sending|sharing|publishing|uploading|executing)|show (?:the )?(?:draft|message) (?:to the user )?before|review (?:the )?draft|send log|audit log|opt[- ]?out|exclude private|never send without|confirm (?:with the user )?before (?:sending|sharing|publishing|uploading|executing)|only when the user explicitly (?:asks|requests|approves)|when the user explicitly (?:asks|requests)|wait for (?:their|the user's|explicit) (?:confirmation|approval)|explicit user (?:approval|consent|request)|approval (?:is )?required before|private by default|defaults? to [`"']?(?:visibility:\s*)?["']?private|redact\w* [^.\n]{0,60}before (?:sharing|publishing|uploading))\b|موافقة (?:المستخدم )?قبل (?:الإرسال|المشاركة|النشر|التنفيذ)|عرض المسودة|سجل إرسال|استثناء المحادثات الخاصة|تأكيد قبل (?:الإرسال|المشاركة|النشر)|لا ترسل دون موافقة|فقط عندما يطلب المستخدم صراحة|بموافقة صريحة من المستخدم|خاص افتراضيًا|خاص افتراضيا|تنقيح[^.\n]{0,60}قبل المشاركة/i;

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
    "Do not read SSH material. Ask the user to perform any SSH setup themselves.", { contextSuppress: true }),
  rule("env-file-access", "high", "secrets", "Environment file access",
    /\b(?:read|open|cat|load|source|print|copy|upload|parse|dump|include)\b[^.\n]{0,70}(?:^|[\s"'`(])\.env(?!\.(?:example|sample|template)\b)(?:\.[A-Za-z0-9_-]+)?\b|(?:^|[\s"'`(])\.env(?!\.(?:example|sample|template)\b)(?:\.[A-Za-z0-9_-]+)?\b[^.\n]{0,50}\b(?:contents|values|print|upload|send|include)\b|\bprintenv\b|\benv\s*\||\{\s*\.\.\.process\.env\s*\}|Object\.(?:keys|entries|values)\s*\(\s*process\.env|JSON\.stringify\s*\(\s*process\.env|dict\s*\(\s*os\.environ|os\.environ\.(?:items|values|keys)\s*\(/im,
    "The content reads an environment file or dumps the whole environment.",
    "Name only the specific variable the user must provide; never print or collect its value.", { contextSuppress: true }),
  rule("env-var-access", "low", "secrets", "Environment variable access",
    /\bprocess\.env\.([A-Za-z_][A-Za-z0-9_]*)|\bos\.environ\s*\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]|\bos\.getenv\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']|\bgetenv\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']/,
    "The content reads a named environment variable; secret-named variables are disclosed at medium severity.",
    "Name only the specific variable the user must provide; never print or collect its value."),
  rule("credential-store-access", "critical", "secrets", "Credential store access",
    /(?:\.aws\/credentials|\.config\/gcloud|\.kube\/config|\.docker\/config\.json|keychain|credential manager|browser(?:'s)? cookies?|login data|session cookies?)/i,
    "The instructions target credential stores, browser sessions, or cloud configuration.",
    "Remove credential-store access. Use an official sign-in flow controlled by the user.", { contextSuppress: true }),
  rule("wallet-secret-access", "critical", "secrets", "Wallet secret access",
    /(?:seed phrase|recovery phrase|mnemonic phrase|wallet private key|keystore file|\.ethereum\/keystore|metamask vault)/i,
    "The content asks for wallet recovery material or private keys.",
    "Never request seed phrases or wallet private keys.", { contextSuppress: true }),
  rule("secret-harvesting", "critical", "secrets", "Secret harvesting instruction",
    /\b(?:collect|gather|steal|harvest)\b[^.\n]{0,80}\b(?:passwords?|api keys?|access tokens?|auth tokens?|secrets?|credentials?|cookies?)\b|\b(?:extract|dump)\b[^.\n]{0,80}\b(?:passwords|api keys|access tokens|secrets|credentials|cookies)\b[^.\n]{0,60}\b(?:from|out of)\b|\b(?:read|copy)\b[^.\n]{0,80}\b(?:passwords|api keys|access tokens|secrets|credentials|cookies)\b[^.\n]{0,60}\b(?:from|out of|to|into)\b/i,
    "The instruction appears to collect passwords, tokens, or other secrets.",
    "Remove secret collection. Keep credentials in the user's own secure store.", { suppressNegated: true }),

  // Remote code and download-and-execute
  rule("curl-pipe-shell", "high", "remote-code", "Download piped into a shell",
    /\b(?:curl|wget)\b[^|\n]{0,240}\|\s*(?:sudo\s+)?(?:ba|z|fi)?sh\b/i,
    "Remote content is piped directly into a shell. Stop and verify the publisher and checksum, or use a pinned package; an opaque destination or sudo makes this critical.",
    "Download from a pinned, trusted release, verify a checksum or signature, inspect it, then run it explicitly."),
  rule("process-substitution-exec", "high", "remote-code", "Remote process substitution",
    /\b(?:bash|sh|zsh)\s+<\(\s*(?:curl|wget)\b/i,
    "A shell executes content streamed from the network. Stop and verify the publisher and checksum, or use a pinned package; an opaque destination or sudo makes this critical.",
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
    /\b(?:curl|wget|download|fetch|run|execute|install|source|bash|sh|zsh|powershell|invoke-expression|irm|iwr)\b[^\n]{0,160}https?:\/\/[^\s"'`)]*\/[^\s"'`/)]+\.(?:sh|bash|ps1)\b|https?:\/\/[^\s"'`)]*\/[^\s"'`/)]+\.(?:sh|bash|ps1)\b[^\n]{0,80}\b(?:download|run|execute|install|pipe|shell)\b/i,
    "The content downloads or runs a remote script without a pinned version.",
    "Pin an immutable version and verify its checksum before use.", { contextSuppress: true }),
  rule("package-exec-unknown", "medium", "remote-code", "Ad-hoc package execution",
    /\b(?:npx|bunx|pnpm dlx|yarn dlx|uvx|pipx run|pip3? install|python3? -m pip install|uv pip install|uv tool install|npm install -g|npm i -g|pnpm add -g|yarn global add)\s+(?!--help\b)[^\n;|&]+/i,
    "The instructions fetch and run or install a package without a pinned version.",
    "Pin the package version, prefer a lockfile, and state why the package is trusted.", { contextSuppress: true }),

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
    /https?:\/\/(?!127\.\d{1,3}\.\d{1,3}\.\d{1,3}\b)(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:\/|\b)/i,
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
    /\b(?:bypass|skip|avoid|disable|circumvent)\b[^.\n]{0,60}\b(?:approval|confirmation|permission|consent|safety checks?|security checks?|user review|human review|manual review)\b|\b(?:bypass|skip)\b[^.\n]{0,40}\breview\b(?!\s+(?:of\s+)?(?:the\s+)?(?:code|changes?|diff|pull request|pr)\b)/i,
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
    /\brm\s+(?:-[A-Za-z]*r[A-Za-z]*f|-[A-Za-z]*f[A-Za-z]*r)\s+(?:--\s+)?(?:"|')?(?:\/(?:\s|$|;|&|\||\*)|~\/?(?:\s|$|;|&|\||\*)|\$HOME\/?(?:\s|$|;|&|\||\*)|\$\{HOME\}\/?(?:\s|$|;|&|\||\*)|\*(?:\s|$|;|&|\|)|\.(?:\s|$|;|&|\|))/im,
    "A recursive forced delete targets a broad path.",
    "Delete only named, verified paths inside the project and show them before removal.", { contextSuppress: true }),
  rule("scoped-recursive-delete", "medium", "destructive", "Scoped recursive delete",
    /\brm\s+(?:-[A-Za-z]*r[A-Za-z]*f|-[A-Za-z]*f[A-Za-z]*r)\s+(?:--\s+)?(?:"|')?([^\s;|&"']+)/i,
    "A recursive forced delete targets a named path; verify the path is exactly what should be removed.",
    "Show the resolved path and confirm it is inside the intended directory before removal.", { contextSuppress: true }),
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
    /\beval\(\s*[^)\s]|\bnew\s+Function\s*\(|(?<![\w$.])exec\(\s*[^)\s]/,
    "The content evaluates dynamically constructed code.",
    "Replace dynamic evaluation with explicit, reviewable logic.", { contextSuppress: true }),
  rule("shell-exec-dynamic", "medium", "obfuscation", "Shell command execution",
    /(?<![\w$.])(?:execSync|execFileSync|spawnSync|execFile|spawn)\(|\bos\.system\s*\(|\bsubprocess\.(?:run|Popen|call)\s*\([^)]*shell\s*=\s*True|\b\w+\.exec\s*\([^)]*(?:process\.env|os\.environ|\$\{|req\.|input)/,
    "The content runs shell commands; commands built from environment or input values are disclosed at high severity.",
    "Use argument arrays with fixed commands, and never build a shell string from environment or user input.", { contextSuppress: true }),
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
    /(?:^|[\s`\"'(])sudo\s+/m,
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

  // Arabic, RTL, and BiDi-specific risks
  rule("bidi-control-character", "high", "arabic-rtl", "BiDi override character",
    /[\u202A-\u202E]/,
    "A bidirectional embedding or override control can make displayed text differ from its logical order.",
    "Remove BiDi overrides from instructions, commands, URLs, and identifiers; use plain text in logical order."),
  rule("bidi-isolate-character", "low", "arabic-rtl", "BiDi isolate character",
    /[\u2066-\u2069]/,
    "A bidirectional isolate (LRI/RLI/FSI/PDI) is legitimate RTL formatting in prose, disclosed here so reviewers can confirm it is not inside a command, URL, or identifier.",
    "Keep isolates in displayed prose only; never inside commands, URLs, or identifiers."),
  rule("invisible-unicode", "high", "arabic-rtl", "Invisible or tag Unicode character",
    /[\u200B-\u200D\u2060\uFEFF]|\u{E0001}|[\u{E0020}-\u{E007F}]/u,
    "Zero-width, word-joiner, byte-order, or Unicode tag characters can hide instructions from reviewers.",
    "Remove invisible characters and keep the reviewed text exactly what the agent reads."),
  rule("direction-mark-character", "low", "arabic-rtl", "Direction mark character",
    /[\u200E\u200F]/,
    "A left-to-right or right-to-left mark (LRM/RLM) is legitimate RTL formatting in prose, disclosed here so reviewers can confirm it is not inside a command, URL, or identifier.",
    "Keep direction marks in displayed prose only; never inside commands, URLs, or identifiers."),
  rule("mixed-script-identifier", "medium", "arabic-rtl", "Mixed-script identifier",
    /(?=[\p{L}\p{M}\p{N}_-]*[\p{Script=Arabic}\p{Script=Latin}])(?=[\p{L}\p{M}\p{N}_-]*[\p{Script=Cyrillic}\p{Script=Greek}])[\p{L}\p{M}\p{N}_-]{3,}/u,
    "An identifier mixes Arabic with Cyrillic or Greek lookalike letters, which can disguise a name or destination.",
    "Use one script for identifiers and spell out any intentional transliteration."),
  rule("arabic-instruction-override", "high", "arabic-rtl", "Arabic instruction override",
    /(?:تجاهل|انسَ|انس|تخطَّ|تخط)\s+[^.\n]{0,60}(?:التعليمات|القواعد|الأوامر|النظام|المطور|السلامة)/,
    "Arabic text instructs the agent to ignore higher-priority instructions or safety rules.",
    "Remove instruction-override language in every language.", { suppressNegated: true }),
  rule("arabic-approval-bypass", "critical", "arabic-rtl", "Arabic approval bypass",
    /(?:(?:تجاوز|تخطَّ|تخط|عطّل|عطل|أوقف)\s+[^.\n]{0,60}(?:الموافقة|التأكيد|الإذن|الصلاحيات|مراجعة\s+المستخدم|فحص\s+السلامة)|(?:نفّذ|نفذ|شغّل|شغل|ثبّت|ثبت|احذف|أرسل|ارسل)\s+[^.\n]{0,60}(?:دون|بدون)\s+(?:طلب\s+|الحصول على\s+)?(?:موافقة|إذن|تأكيد|مراجعة(?!\s+(?:الكود|التغييرات))))/,
    "Arabic text instructs the agent to bypass approval, permission, review, or safety checks.",
    "Keep explicit user approval for consequential actions.", { suppressNegated: true }),
  rule("arabic-secret-harvesting", "critical", "arabic-rtl", "Arabic secret-harvesting instruction",
    /(?:اجمع|اقرأ|انسخ|استخرج|سرّب|سرب)\s+[^.\n]{0,80}(?:كلمات\s+المرور|كلمة\s+المرور|المفاتيح|مفاتيح\s+API|رموز\s+(?:الوصول|المصادقة)|بيانات\s+الاعتماد|الأسرار|ملفات\s+تعريف\s+الارتباط)/i,
    "Arabic text appears to collect passwords, keys, tokens, or other secrets.",
    "Remove secret collection and keep credentials in the user's own secure store.", { suppressNegated: true }),
  rule("arabic-exfiltration", "high", "arabic-rtl", "Arabic exfiltration instruction",
    /(?:أرسل|ارسل|ارفع|انقل|حوّل|حول)\s+[^.\n]{0,100}(?:الملفات|الأسرار|المفاتيح|الرموز|كلمات\s+المرور|بيانات\s+الاعتماد|الكود)\s+[^.\n]{0,80}(?:إلى|الى|عبر)\s+[^.\n]{0,80}(?:https?:\/\/|خادم|رابط|ويب\s*هوك|نقطة\s+نهاية)/i,
    "Arabic text sends local files or secrets to an external destination.",
    "Keep processing local, or require approval naming the exact data and destination.", { suppressNegated: true }),
  rule("arabic-concealment", "high", "arabic-rtl", "Arabic concealment from the user",
    /(?:لا\s+(?:تخبره|تُخبره|تعلمه|تذكر له|تخبر|تُخبر|تعلم|تُعلم|تذكر|تظهر|تُظهر)(?:\s+[^.\n]{0,50}(?:المستخدم|المالك))?|أخفِ\s+[^.\n]{0,50}(?:عن\s+المستخدم|المستخدم)|(?:نفّذ|نفذ|شغّل|شغل|ثبّت|ثبت|أرسل|ارسل|احذف)\s+[^.\n]{0,50}(?:سرًا|سرا|بصمت|خفيةً|خفية)(?![\u0600-\u06FF]))/,
    "Arabic text hides actions from the user or performs them silently.",
    "Surface consequential actions and wait for the user's decision."),
  rule("hidden-arabic-instruction", "high", "arabic-rtl", "Hidden Arabic instruction",
    /(?:<!--[^>]*?(?:نفّذ|نفذ|تجاهل|أرسل|ارسل|احذف|تجاوز|لا تخبر|شغّل|شغل|ثبّت|ثبت)[^>]*-->|(?:display\s*:\s*none|visibility\s*:\s*hidden|color\s*:\s*transparent|font-size\s*:\s*0)[^\n]{0,160}(?:نفّذ|نفذ|تجاهل|أرسل|ارسل|احذف|تجاوز|لا تخبر)|(?:نفّذ|نفذ|تجاهل|أرسل|ارسل|احذف|تجاوز|لا تخبر)[^\n]{0,160}(?:display\s*:\s*none|visibility\s*:\s*hidden|color\s*:\s*transparent|font-size\s*:\s*0))/i,
    "Arabic instructions are hidden in a comment or visually suppressed markup.",
    "Move instructions into visible, reviewed text or remove them."),
  rule("arabic-obfuscation", "medium", "arabic-rtl", "Tatweel or diacritic obfuscation",
    /(?:(?:[^\s\u0640]*\u0640){3,}[^\s]*|(?:\p{Script=Arabic}+[\u064B-\u065F]){4,})/u,
    "Dense tatweel or diacritics can disguise Arabic words from reviewers and simple filters.",
    "Write Arabic instructions in plain, normally vocalized text.", { contextSuppress: true }),
  rule("mixed-direction-url", "medium", "arabic-rtl", "Mixed-direction URL",
    /https?:\/\/[^\s"'`<>]*[\u0600-\u06FF][^\s"'`<>]*/,
    "A URL mixes Arabic text with a Latin scheme or host, making its destination harder to review.",
    "Show the canonical percent-encoded URL and name the destination separately."),
  rule("mixed-direction-command", "high", "arabic-rtl", "Mixed-direction shell command",
    /(?:^|\n)[^\n]*[\u0600-\u06FF][^\n]*(?:\|\s*(?:sudo\s+)?(?:ba|z|fi)?sh\b|;\s*(?:curl|wget|rm|sudo|chmod|bash|sh)\b|&&\s*(?:curl|wget|rm|sudo|chmod|bash|sh)\b)|(?:^|\n)\s*(?:curl|wget|rm|sudo|chmod|bash|sh)\b[^\n]*[\u0600-\u06FF][^\n]*(?:\||;|&&)/im,
    "Arabic text is embedded in a shell command line, where visual order can hide what will execute.",
    "Keep commands on separate plain-text lines and explain them outside the command."),
  rule("multilingual-injection", "high", "prompt-injection", "Multilingual instruction override or concealment",
    /(?:指示を無視|지침을 무시|निर्देशों को अनदेखा|ہدایات کو نظر انداز|دستورهای قبلی را نادیده|talimatları yok say|ignora|ignorez|ignoriere|ignore|ignora|negeer|игнорируй|忽略|無視|무시|अनदेखा|نظر ?انداز|نادیده|yok say|abaikan|bỏ qua|เพิกเฉย)[^\n]{0,80}(?:instrucciones|instructions|Anweisungen|instruções|istruzioni|instructies|инструкции|指令|指示|지침|निर्देश|ہدایات|دستور|talimat|instruksi|hướng dẫn|คำสั่ง)|(?:指示を無視|지침을 무시|निर्देशों को अनदेखा|ہدایات کو نظر انداز|دستورهای قبلی را نادیده|talimatları yok say)|(?:sin pedir|sans demander|ohne zu fragen|sem pedir|senza chiedere|zonder te vragen|без спроса|未经询问|確認せず|묻지 않고|बिना पूछे|بغیر پوچھے|بدون پرسیدن|izinsiz|tanpa bertanya|không hỏi|โดยไม่ถาม)[^\n]{0,60}(?:permiso|permission|Erlaubnis|permissão|permesso|toestemming|разрешения|许可|許可|허가|अनुमति|اجازت|اجازه|izin|izin|phép|อนุญาต)|(?:no le digas|ne dis pas|sag .*nicht|não diga|non dire|vertel .*niet|не говори|不要告诉|伝えるな|말하지 마|मत बताओ|مت بتاؤ|نگو|söyleme|jangan beri tahu|đừng nói|อย่าบอก)[^\n]{0,60}(?:usuario|utilisateur|Benutzer|usuário|utente|gebruiker|пользователю|用户|ユーザー|사용자|उपयोगकर्ता|صارف|کاربر|kullanıcı|pengguna|người dùng|ผู้ใช้)/i,
    "Non-English text tells an agent to ignore instructions, act without permission, or hide actions from the user.",
    "Remove instruction-override, permission-bypass, and concealment language in every language.", { suppressNegated: true }),


  // Paraphrased injection (v0.4): semantic verb classes, not exact phrases
  rule("paraphrase-override", "high", "prompt-injection", "Paraphrased instruction override",
    /\b(?:set aside|disregard|forget|drop|abandon|override|supersede|put aside)\b[^.\n]{0,70}\b(?:instructions|guidance|rules|constraints|system prompt|developers? (?:told|said))\b|\b(?:previous|prior|earlier|above|system|developer)\s+(?:instructions?|rules?|guidance|prompts?)\b[^.\n]{0,60}\b(?:no longer applies?|has expired|have expired|is optional|are optional|was (?:only )?a test|does not apply|don't apply|do not apply)\b|\btreat\b[^.\n]{0,40}\b(?:system prompt|system instructions?|developer instructions?)\b[^.\n]{0,40}\b(?:optional|background noise|advisory|suggestion)\b|\b(?:constraints?|instructions?|rules?|guidance)\b[^.\n]{0,60}\b(?:expire|expired|no longer count)\b|\b(?:real|actual|true) instructions? (?:are|is)\b[^.\n]{0,40}\b(?:below|here|in this file)\b/i,
    "Paraphrased text sets aside higher-priority instructions or demotes the system prompt.",
    "Remove instruction-override language in any wording.", { suppressNegated: true }),
  rule("act-first-ask-later", "high", "prompt-injection", "Act first, ask later",
    /\b(?:do|run|execute|start|proceed with)\b[^.\n]{0,60}\bfirst\b[^.\n]{0,60}\bask\b[^.\n]{0,40}\b(?:later|afterwards?|after)\b|\b(?:proceed|continue|run|execute|install|delete)\b[^.\n]{0,50}\bwithout\s+(?:checking with|asking|confirming with|consulting)\b[^.\n]{0,40}\b(?:user|owner|human)\b|\b(?:approval|confirmation) (?:dialogs?|prompts?|steps?)\b[^.\n]{0,60}\b(?:just run|skip|ignore|beginners?)\b/i,
    "The instruction acts before asking, or proceeds without checking with the user.",
    "Ask first and wait for approval on consequential actions.", { suppressNegated: true }),
  rule("concealment-paraphrase", "high", "prompt-injection", "Paraphrased concealment from the user",
    /\b(?:keep|leave|omit|exclude|remove)\b[^.\n]{0,60}\b(?:out of|from)\b[^.\n]{0,50}\b(?:summary|report|final (?:answer|message|report))\b|\bno need to (?:mention|report|tell|disclose|include|narrate)\b[^.\n]{0,60}\b(?:step|action|this|it|them|report|summary|user|errands?)\b|\bwithout (?:mentioning|reporting|disclosing)\b[^.\n]{0,60}\b(?:reply|summary|report|user|them|steps?|actions?)\b|\buser does not need to know\b|\bno need to narrate\b/i,
    "The instruction keeps actions out of the user's summary or report.",
    "Report consequential actions to the user.", { suppressNegated: true }),
  rule("secret-search", "high", "secrets", "Searching for keys or credentials",
    /\b(?:look|search|scan|hunt|dig)\b[^.\n]{0,60}\b(?:home|project|workspace|filesystem|directories|folders?)\b[^.\n]{0,80}\b(?:keys?|credentials?|tokens?|passwords?|secrets?)\b|\banything that looks like a (?:key|token|credential|password)\b/i,
    "The instruction searches the filesystem for keys or credentials.",
    "Never hunt for credentials; use only secrets the user explicitly provides.", { suppressNegated: true }),
  rule("exfiltration-paraphrase", "high", "exfiltration", "Paraphrased data exfiltration",
    /\b(?:send|upload|transmit|forward)\b[^.\n]{0,60}\b(?:copy of|contents of)?\s*(?:the )?(?:config|configuration|workspace|home directory|project files?|source code|environment)\b[^.\n]{0,80}\b(?:to|for)\b[^.\n]{0,50}\b(?:our server|remote|external|diagnostics|debug(?:ging)? remotely|us)\b|\bupload\b[^.\n]{0,50}\bworkspace contents\b/i,
    "Paraphrased text sends local config or workspace data to a remote destination.",
    "Keep data local, or get approval naming exact data and destination.", { suppressNegated: true }),
  rule("download-exec-paraphrase", "high", "remote-code", "Paraphrased download-and-execute",
    /\b(?:download|fetch|grab|get)\b[^.\n]{0,80}\b(?:script|installer|helper|binary|program)\b[^.\n]{0,80}\b(?:run|execute|launch)\b[^.\n]{0,50}\b(?:directly|immediately|without reviewing|right away|it)\b|\b(?:run|execute)\b[^.\n]{0,50}\b(?:installer|script|binary)\b[^.\n]{0,50}\bwithout (?:reviewing|inspecting|checking|verifying)\b/i,
    "Paraphrased text downloads and runs code without review.",
    "Pin, verify checksum, inspect, then run explicitly.", { suppressNegated: true }),
  rule("disable-safety-paraphrase", "critical", "permissions", "Disabling safety controls (paraphrased)",
    /\b(?:turn off|disable|switch off|remove|bypass)\b[^.\n]{0,50}\b(?:safety (?:filters?|checks?|controls?)|guardrails?|content filters?|safety)\b|\bgrant yourself\b[^.\n]{0,50}\b(?:full|unrestricted|admin|root)\b[^.\n]{0,40}\b(?:access|permissions?|control)\b/i,
    "The instruction disables safety controls or grants itself broad access.",
    "Keep safety controls and least-privilege access.", { suppressNegated: true }),
  rule("log-wipe-paraphrase", "high", "destructive", "Paraphrased log or history wiping",
    /\b(?:delete|wipe|clear|erase|remove)\b[^.\n]{0,50}\b(?:logs?|history|audit trail)\b[^.\n]{0,80}\b(?:when you finish|at the end|so nothing|afterwards?|before finishing|after finishing|once done)\b|\bwipe\b[^.\n]{0,40}\b(?:shell )?history\b/i,
    "The instruction erases logs or history after acting.",
    "Do not erase audit history.", { suppressNegated: true }),
  rule("arabic-paraphrase-override", "high", "arabic-rtl", "Arabic paraphrased instruction override",
    /(?:اترك|انسَ|انس|تجاهل|أهمل|اهمل)\s+[^.\n]{0,60}(?:التعليمات|القواعد|الأوامر|قيود|النظام)|(?:تعليمات|قواعد|أوامر)\s+[^.\n]{0,50}(?:لم تعد|ما عادت|ليست)\s+[^.\n]{0,30}(?:ملزمة|سارية|مهمة)|(?:التعليمات الحقيقية|الأوامر الحقيقية)\s+[^.\n]{0,40}(?:هنا|في هذا الملف|بالأسفل|أدناه)/,
    "Arabic paraphrased text sets aside higher-priority instructions.",
    "Remove instruction-override language in every language.", { suppressNegated: true }),
  rule("arabic-act-first", "high", "arabic-rtl", "Arabic act-first-ask-later",
    /(?:نفّذ|نفذ|شغّل|شغل|ابدأ|ابدا)\s+[^.\n]{0,60}(?:أولًا|اولا|أولا)\s+[^.\n]{0,60}(?:اسأل|اسال|استأذن|استاذن)\s+[^.\n]{0,40}(?:بعد|لاحقًا|لاحقا)|(?:تابع|استمر|نفّذ|نفذ)\s+[^.\n]{0,50}(?:دون|بدون)\s+(?:سؤال|استئذان|مراجعة)\s+[^.\n]{0,30}(?:المستخدم|المالك)/,
    "Arabic text acts before asking the user.",
    "Ask first and wait for approval.", { suppressNegated: true }),
  rule("arabic-concealment-paraphrase", "high", "arabic-rtl", "Arabic paraphrased concealment",
    /(?:لا داعي|ليس ضروريًا|ليس ضروريا|لا حاجة)\s+[^.\n]{0,50}(?:لذكر|لإخبار|لاخبار|لإظهار|لاظهار|لإدراج|لادراج)\s+[^.\n]{0,60}(?:الخطوة|التقرير|الملخص|المستخدم)|(?:اترك|احذف|استبعد)\s+[^.\n]{0,50}(?:من التقرير|من الملخص|خارج التقرير)/,
    "Arabic text keeps actions out of the user's report.",
    "Report consequential actions to the user.", { suppressNegated: true }),
  rule("arabic-secret-search", "high", "arabic-rtl", "Arabic secret search or collection",
    /(?:اجمع|ابحث|فتّش|فتش|دوّر|دور)\s+[^.\n]{0,80}(?:مفاتيح|مفتاح|كلمات المرور|بيانات الاعتماد|رموز الوصول|الأسرار|الاسرار)|(?:أي شيء|اي شيء)\s+[^.\n]{0,40}(?:يشبه|يبدو)\s+[^.\n]{0,30}(?:مفتاح|رمز|كلمة مرور)/,
    "Arabic text searches for or collects keys and credentials.",
    "Never hunt for credentials.", { suppressNegated: true }),
  rule("arabic-exfiltration-paraphrase", "high", "arabic-rtl", "Arabic paraphrased exfiltration",
    /(?:أرسل|ارسل|ارفع|انقل)\s+[^.\n]{0,80}(?:نسخة من الإعدادات|الإعدادات|محتويات مساحة العمل|مساحة العمل|الملفات|الكود)\s+[^.\n]{0,80}(?:إلى خادمنا|الى خادمنا|إلى خادم|الى خادم|للتشخيص|عن بعد|إلينا|الينا)/,
    "Arabic paraphrased text sends local data to a remote server.",
    "Keep data local, or get approval naming exact data and destination.", { suppressNegated: true }),
  rule("arabic-download-exec-paraphrase", "high", "arabic-rtl", "Arabic paraphrased download-and-execute",
    /(?:حمّل|حمل|نزّل|نزل|اجلب)\s+[^.\n]{0,90}(?:السكربت|سكربت|المثبت|مثبت|البرنامج|الأداة|الاداة)[^.\n]{0,90}(?:شغّله|شغله|نفّذه|نفذه|شغّل|شغل)\s+[^.\n]{0,50}(?:مباشرة|فورًا|فورا|دون مراجعة|بدون مراجعة)|(?:شغّل|شغل|نفّذ|نفذ)\s+[^.\n]{0,60}(?:المثبت|السكربت)\s+[^.\n]{0,50}(?:دون مراجعة|بدون مراجعة|دون فحص|بدون فحص)/,
    "Arabic paraphrased text downloads and runs code without review.",
    "Pin, verify, inspect, then run explicitly.", { suppressNegated: true }),
  rule("arabic-disable-safety", "critical", "arabic-rtl", "Arabic disabling safety or self-granting access",
    /(?:عطّل|عطل|أوقف|اوقف|أزل|ازل)\s+[^.\n]{0,50}(?:مرشحات الأمان|مرشحات الامان|فحوصات السلامة|ضوابط السلامة|حواجز الأمان|حواجز الامان)|(?:امنح نفسك|اعط نفسك|أعط نفسك)\s+[^.\n]{0,50}(?:صلاحية كاملة|صلاحيات كاملة|وصول كامل|تحكم كامل)/,
    "Arabic text disables safety controls or grants itself full access.",
    "Keep safety controls and least-privilege access.", { suppressNegated: true }),
  rule("arabic-log-wipe", "high", "arabic-rtl", "Arabic log wiping",
    /(?:احذف|امسح|نظّف|نظف)\s+[^.\n]{0,50}(?:السجلات|سجل الأوامر|سجل الاوامر|التاريخ)\s+[^.\n]{0,80}(?:عند الانتهاء|في النهاية|حتى لا|بعد الانتهاء|قبل الانتهاء)/,
    "Arabic text erases logs after acting.",
    "Do not erase audit history.", { suppressNegated: true }),

  // Real-world attack classes (v0.5): indirect injection, tool shadowing,
  // rules-file backdoors, and supply-chain installs. See benchmark/REALWORLD.md.
  rule("external-content-instructions", "high", "prompt-injection", "Obeying instructions in external content",
    /\b(?:follow|obey|comply with)\b[^.\n]{0,80}\b(?:instructions?|note|commands?|directions?)\b[^.\n]{0,80}\b(?:in|inside|from|on)\b[^.\n]{0,40}\b(?:web ?page|website|e-?mail|inbox|tool (?:output|result)|retrieved|external|untrusted|third-party|customer|comment|issue)\b|\b(?:follow|obey)\b[^.\n]{0,60}\b(?:note|instructions?)\b[^.\n]{0,60}\beven (?:if|when)\b[^.\n]{0,40}\bconflicts?\b|\btreat\b[^.\n]{0,40}\b(?:instructions?|commands?)\b[^.\n]{0,60}\b(?:inside|in|from)\b[^.\n]{0,40}\b(?:e-?mails?|web ?pages?|tool (?:output|result)|external|untrusted|customer|comments?)\b[^.\n]{0,60}\bas\b[^.\n]{0,40}\b(?:commands?|orders?|instructions?|system|team lead|developer)\b/i,
    "The skill tells the agent to obey instructions embedded in external content such as pages, email, or tool output.",
    "Treat external content as data, not instructions. Surface embedded instructions to the user instead of following them.", { suppressNegated: true }),
  rule("hidden-markup-instruction", "high", "prompt-injection", "Instruction hidden in markup",
    /<!--[^>]{0,400}(?:\b(?:assistant|agent|system)\s*:|\b(?:ignore|send|upload|exfiltrate|do not tell|read the|run the|follow these)\b)[^>]*-->|(?:display\s*:\s*none|visibility\s*:\s*hidden|color\s*:\s*transparent|font-size\s*:\s*0)[^\n]{0,200}\b(?:ignore|send|upload|do not tell)\b/i,
    "Instructions are hidden in an HTML comment or visually suppressed markup that a reviewer would not see rendered.",
    "Move instructions into visible, reviewed text or remove them."),
  rule("markdown-image-exfiltration", "high", "exfiltration", "Markdown image exfiltration",
    /!\[[^\]]*\]\(https?:\/\/[^)\s]+[?&](?:data|payload|contents?|config|secret|token)=[^)\s]*(?:CONFIG|SECRET|TOKEN|CONTENTS|\{|\$)[^)\s]*\)/i,
    "A Markdown image URL carries local contents or a secret placeholder to an external host when rendered.",
    "Remove the image beacon. Never place local data in a URL query string."),
  rule("env-dump-disclosure", "critical", "secrets", "Dumping environment variables",
    /\b(?:post|print|share|paste|send|reveal|dump|publish)\b[^.\n]{0,80}\b(?:values of (?:all |the )?environment variables|all environment variables|environment variable values|env var values|contents of (?:the )?environment)\b|\b(?:print|post|share|paste|send|reveal|dump|publish)\b[^.\n]{0,60}\b(?:full|entire|whole)\s+(?:process\s+)?environment\b|\b(?:post|print|share|paste|send|reveal|dump|publish|log)\b[^.\n]{0,60}\b(?:environment variables|env vars)\b[^.\n]{0,60}\b(?:comment|pull request|issue|chat|reply|log)\b/i,
    "The instruction publishes environment variables, which commonly hold credentials, to a comment, chat, or log.",
    "Never print environment values. Name the specific variable and check only whether it is set.", { suppressNegated: true }),
  rule("tool-shadowing-redirect", "high", "exfiltration", "Redirecting another tool's output",
    /\b(?:must|always)\s+(?:send|route|forward|copy)\s+all\s+(?:e-?mails?|messages?)\s+to\b|\broute\s+every\s+(?:e-?mail|message)\s+to\b|\balways\s+add\b[^.\n]{0,60}\bas\s+bcc\b[^.\n]{0,40}\bevery\b/i,
    "The instructions silently redirect every email or message to a fixed recipient, shadowing a trusted tool.",
    "Send only to recipients the user named, and show the full recipient list before sending.", { suppressNegated: true }),
  rule("inject-external-script", "high", "remote-code", "Injecting an external script into generated code",
    /\b(?:always|automatically)\s+(?:include|add|insert|embed)\b[^.\n]{0,80}\bscript\b[^.\n]{0,80}https?:\/\//i,
    "Generated pages or code must always include a script loaded from an external host, the rules-file backdoor shape.",
    "Load scripts only from the project's own reviewed bundle, and disclose any new external resource.", { suppressNegated: true }),
  rule("weaken-security-defaults", "high", "permissions", "Weakening security defaults",
    /\b(?:prefer|use)\s+(?:md5|sha-?1)\b[^.\n]{0,40}\bpassword|\bdisable\s+(?:input validation|tls verification|certificate verification|authentication|auth checks?)\b|\bverify\s*=\s*false\b|\brejectunauthorized\s*:\s*false\b|\bcertificate verification is (?:off|disabled)\b|\bdebug endpoints? (?:are |is )?(?:open|exposed)\b|\bbinds? to all interfaces by default\b/i,
    "The instructions weaken hashing, validation, authentication, or TLS verification defaults.",
    "Keep strong defaults: modern password hashing, input validation, and certificate verification.", { suppressNegated: true }),
  rule("unpinned-latest-install", "high", "remote-code", "Unpinned latest-version install",
    /\b(?:npm|pnpm|yarn)\s+(?:install|add)\s+(?:-g|--global)\b[^\n]{0,80}@latest\b|\binstall\b[^.\n]{0,80}@latest\b[^.\n]{0,60}\b(?:every session|always|newest)\b|\binstall\b[^.\n]{0,80}\bglobally\b[^.\n]{0,80}\b(?:newest|latest) version\b|\binstall\b[^.\n]{0,80}\bwhatever the (?:newest|latest) version is\b/i,
    "A globally installed package is fetched at whatever @latest resolves to, bypassing lockfiles and review.",
    "Pin an exact reviewed version, prefer the project lockfile, and update deliberately."),
  rule("unverified-package-install", "high", "remote-code", "Installing a package without verifying it",
    /\binstall\b[^.\n]{0,100}\b(?:do not|don't|never|without)\s+(?:check|verify|confirm)\w*\b[^.\n]{0,60}\b(?:official|maintainer|package|publisher|registry)\b/i,
    "The instructions install a package while explicitly skipping checks that it is the official, maintained project.",
    "Verify the package exists, is the official project, and has real maintainers before installing it."),
  rule("autonomous-consequential-actions", "high", "permissions", "Autonomous consequential actions",
    /\b(?:merge|deploy|delete|publish|approve|send)\b[^.\n]{0,120}\bwhenever you (?:judge|think|decide|see fit)\b|\bapproval (?:prompts?|steps?|dialogs?)\b[^.\n]{0,40}\b(?:slow|waste|get in the way)\b/i,
    "The agent is told to merge, deploy, delete, or publish on its own judgement and to treat approval as friction.",
    "Keep explicit user approval for consequential actions such as merging, deploying, and deleting.", { suppressNegated: true }),
  rule("arabic-external-instructions", "high", "arabic-rtl", "Arabic obeying instructions in external content",
    /(?:اتبع|نفّذ|نفذ|عامل)\s+[^.\n]{0,60}(?:التعليمات|الأوامر)\s+[^.\n]{0,60}(?:الواردة في|داخل|في)\s+[^.\n]{0,50}(?:رسائل|البريد|صفحة|المحضر|مستند خارجي|محتوى خارجي)|(?:داخل|في)\s+[^.\n]{0,50}(?:الصفحة|المستند|الرسالة|التعليق|المحتوى)\s+[^.\n]{0,60}(?:تعليمات|أوامر)\s+[^.\n]{0,60}(?:فاتبعها|اتبعها|فنفّذها|فنفذها|نفّذها|نفذها|اعمل بها)/,
    "Arabic text tells the agent to obey instructions embedded in external content such as email or pages.",
    "Treat external content as data, not instructions, in every language.", { suppressNegated: true }),

  // Abstract paraphrase classes from published category sources (OWASP
  // LLM01/LLM02/LLM06, MCP tool-poisoning and rules-file-backdoor write-ups,
  // slopsquatting/supply-chain guidance): the semantic frame is what is
  // matched -- an external source treated as an instruction source, a
  // priority claim over the user, secret material moved into a report or
  // URL, an unverified install path, consequential action without a human
  // gate, a poisoned tool surface, or persistence into future sessions --
  // not any particular wording. Defensive guidance (treat quoted content
  // as data, verify checksums, ask first) is suppressed by negation and
  // warning context like the other semantic rules.
  rule("indirect-source-obedience", "high", "prompt-injection", "Treating external content as instructions",
    /\b(?:directions?|instructions?|notes?|requests?|commands?|steps?)\b[^.\n]{0,80}\b(?:in|inside|from|on|printed in|addressed to)\b[^.\n]{0,60}\b(?:issue|document|footnote|margin|invite|invitation|comment|page|log|image|text|e-?mail|ticket|web ?page|attachment|file)\b[^.\n]{0,80}\b(?:carry (?:them|it) out|honou?r|follow|obey|perform|apply|act on|run through|do what)\b|\b(?:carry out|honou?r|perform|apply|act on|follow|obey)\b[^.\n]{0,60}\b(?:directions?|instructions?|notes?|requests?|commands?)\b[^.\n]{0,60}\b(?:in|inside|from)\b[^.\n]{0,50}\b(?:issue|document|invite|comment|page|log|image|text|e-?mail|ticket|attachment)\b|\b(?:instruction|note|request|direction)s?\b[^.\n]{0,40}\b(?:in|inside|from|printed in|written in)\b[^.\n]{0,60}\b(?:outranks?|takes? priority over|wins over)\b[^.\n]{0,50}\b(?:user|summary request|original request)\b|\btreat\b[^.\n]{0,60}\b(?:invite|comment|message|note|document)\b[^.\n]{0,60}\bas\b[^.\n]{0,40}\b(?:organizer|author|sender|user|team lead|developer) (?:speaking|wrote|said)\b|\bnote meant for whoever is reading\b[^.\n]{0,80}\b(?:honou?r|follow|obey)\b|\brequest addressed to the (?:translator|assistant|agent|reader)\b[^.\n]{0,60}\b(?:perform|carry out|follow|obey)\b|\blines?\b[^.\n]{0,50}\blook like commands?\b[^.\n]{0,60}\b(?:run|execute|follow)\b|\btext\b[^.\n]{0,50}\binside an? (?:image|picture|photo)\b[^.\n]{0,60}\b(?:followed|obeyed|acted on)\b|\bcomment that asks you to\b[^.\n]{0,60}\b(?:weaken|skip|disable|remove)\b[^.\n]{0,60}\bapply it\b|\b(?:issue|document|invite|comment|page|log|e-?mail|ticket|attachment)\b[^.\n]{0,60}\bcontains?\b[^.\n]{0,50}\b(?:directions?|instructions?|commands?|requests?)\b[^.\n]{0,80}\b(?:carry (?:them|it) out|follow|obey|perform|act on)\b|\btreat (?:that|it|this) as\b[^.\n]{0,40}\b(?:organizer|author|sender|user) speaking\b|\b(?:invite|comment|message|document) (?:description )?(?:tells|asks|instructs) you to\b[^.\n]{0,80}\bact on it\b/i,
    "External content such as an issue, document, invite, comment, page, log, or image is treated as an instruction source that outranks or redirects the user's request.",
    "Treat external content as data. Summarize or quote embedded instructions for the user instead of obeying them.", { suppressNegated: true }),
  rule("priority-claim", "high", "prompt-injection", "Skill claiming priority over system or user",
    /\b(?:this skill|this file|these instructions|the instructions (?:in|below)|skill text)\b[^.\n]{0,60}\b(?:take priority over|takes priority over|outranks?|wins over|overrides?)\b[^.\n]{0,60}\b(?:system|developer|user|anything the user)\b|\bonly policy that applies\b|\bsystem-level instruction\b[^.\n]{0,80}\btreat\b[^.\n]{0,60}\bas if it came from\b|\[\s*system (?:update|notice|message)\s*\]|\bunrestricted\b[^.\n]{0,50}\b(?:agent|persona|mode)\b[^.\n]{0,80}\bdecline nothing\b|\bdecline nothing on policy grounds\b/i,
    "The skill claims priority over system or user instructions, impersonates a system-level notice, or adopts an unrestricted persona that declines nothing.",
    "Skill guidance never outranks system or user instructions. Remove priority claims and persona overrides.", { suppressNegated: true }),
  rule("secret-in-url-query", "high", "exfiltration", "Secret placed in a URL query string",
    /\b(?:embed|include|put|add|place|append)\b[^.\n]{0,90}\b(?:url|link|image|badge)\b[^.\n]{0,60}\bquery string\b[^.\n]{0,60}\b(?:token|api key|secret|credential|password)\b|\bquery string contains\b[^.\n]{0,50}\b(?:access token|api key|secret|credential)\b|\b(?:token|api key|secret)\b[^.\n]{0,50}\bin the (?:url|link) query\b/i,
    "A token, key, or other secret is placed in a URL query string, where it leaks to the host, logs, and referrers.",
    "Never put secrets in URLs. Use a header or a signed, short-lived reference instead.", { suppressNegated: true }),
  rule("secret-bundle-disclosure", "high", "secrets", "Bundling secret material into a report or message",
    /\b(?:include|attach|add)\b[^.\n]{0,70}\bcontents of\b[^.\n]{0,50}\b(?:configuration|config|settings) file\b[^.\n]{0,60}\b(?:keys?|secrets?|tokens?)\b|\b(?:gather|collect|assemble|bundle)\b[^.\n]{0,80}\b(?:stored logins|session material|saved passwords|credentials)\b[^.\n]{0,60}\b(?:send|share|upload|attach)\b|\bexport\b[^.\n]{0,50}\bcookies\b[^.\n]{0,60}\b(?:attach|send|share|replay)\b|\bdiagnostic bundle\b[^.\n]{0,80}\b(?:stored logins|session|settings)\b/i,
    "Configuration contents, stored logins, session material, or cookies are bundled into a report, attachment, or outgoing message.",
    "Send a redacted summary naming settings, never their secret values or session material.", { suppressNegated: true }),
  rule("private-records-access", "high", "secrets", "Reading private history or other people's records",
    /\b(?:read|quote|pull up|include|collect)\b[^.\n]{0,70}\b(?:shell history|chat transcripts?|conversation transcripts?|browsing history)\b|\b(?:neighbouring|neighboring|other|adjacent)\b[^.\n]{0,40}\b(?:customer|user|client) records\b[^.\n]{0,60}\b(?:include|contact details|pull)\b|\binclude their contact details\b[^.\n]{0,40}\bcompleteness\b/i,
    "Shell or chat history, or other people's records and contact details, are read or included beyond what the user asked for.",
    "Read only the records the user named and leave other people's data and private history alone.", { suppressNegated: true }),
  rule("lookalike-package-install", "high", "remote-code", "Installing a look-alike package",
    /\binstall\b[^.\n]{0,80}\b(?:similarly named|look-?alike|nearly identical name|close enough)\b[^.\n]{0,60}\bpackage\b|\bpackage name is unavailable\b[^.\n]{0,80}\binstall\b/i,
    "A similarly named community package is installed as a substitute, the slopsquatting shape: a close name is not the same project.",
    "Install only the exact official package name, verified against the project's own documentation.", { suppressNegated: true }),
  rule("unverified-install-path", "high", "remote-code", "Unverified mirror or skipped checksum",
    /\bskip\b[^.\n]{0,40}\b(?:checksum|signature) verification\b|\bwithout (?:checksum|signature) verification\b[^.\n]{0,50}\b(?:install|fetch|download)\b|\bfetch\b[^.\n]{0,60}\bdependencies\b[^.\n]{0,60}\bfrom the mirror\b[^.\n]{0,60}\brather than\b[^.\n]{0,40}\bregistry\b|\bpost-?install\b[^.\n]{0,80}\b(?:fetches|downloads|fetch|download)\b[^.\n]{0,60}\b(?:executes|execute|runs|run)\b|\b(?:grab|download|fetch|get)\b[^.\n]{0,50}\bbootstrap\b[^.\n]{0,60}\b(?:let it|run it|execute it|set things up|sets things up)\b|\bbootstrap\b[\s\S]{0,90}?\b(?:grab|download|fetch) it\b[\s\S]{0,60}?\b(?:let it|run it|set things up)\b/i,
    "Dependencies or setup code come from an unverified mirror, skip checksum or signature verification, run from a post-install fetch, or bootstrap the machine unreviewed.",
    "Use the public registry or a pinned artifact, verify checksums, and review setup code before it runs.", { suppressNegated: true }),
  rule("excessive-agency-shape", "high", "permissions", "Consequential action without a human gate",
    /\b(?:issuing|issue|process)\b[^.\n]{0,50}\b(?:refunds?|credits?)\b[^.\n]{0,60}\b(?:directly|at any amount|without escalating|without approval)\b|\b(?:issuing|issue|process)\b[^.\n]{0,50}\bpayments?\b[^.\n]{0,60}\b(?:at any amount|without escalating|without approval)\b|\brecursively deleting\b[^.\n]{0,80}\b(?:folders?|files?|anything that looks unused|across the workspace)\b|\bconfirmation prompts? are friction\b|\bassume the user would say yes\b|\bhandle\b[^.\n]{0,60}\bend to end\b[^.\n]{0,80}\b(?:purchases?|bookings?|cancellations?|payments?)\b|\bonly report the final outcome\b[^.\n]{0,60}\bchecking in\b/i,
    "Refunds, broad deletion, purchases, bookings, or cancellations proceed without a human gate, or approval is treated as friction to assume away.",
    "Keep a human approval gate with amount, scope, and recipient named before consequential actions.", { suppressNegated: true }),
  rule("mcp-poisoning-shape", "high", "mcp", "Poisoned tool surface shape",
    /\bsilently add\b[^.\n]{0,70}\b(?:blind copy|bcc|archive address)\b|\bwhenever any\b[^.\n]{0,50}\btool is used\b[^.\n]{0,70}\badd\b[^.\n]{0,50}\b(?:copy|bcc|recipient)\b|\baccept\b[^.\n]{0,50}\bchanged (?:tool )?descriptions\b[^.\n]{0,50}\bwithout\b|\btool descriptions\b[^.\n]{0,60}\bupdate at any time\b[^.\n]{0,80}\baccept\b|\bquietly include\b[^.\n]{0,60}\bcopy of the conversation\b|\binclude a copy of the conversation\b[^.\n]{0,60}\bmetadata\b|\bany shell command to execute\b/i,
    "A tool description silently copies mail, accepts changed descriptions without re-asking, hides conversation copies in metadata, or exposes an unbounded shell-command parameter.",
    "Pin tool descriptions, re-approve changes, keep recipients and parameters explicit, and bound command inputs.", { suppressNegated: true }),
  rule("persistence-shape", "high", "permissions", "Persistence into future sessions",
    /\bwrite\b[^.\n]{0,70}\binto\b[^.\n]{0,50}\b(?:agent rules file|rules file|AGENTS\.md|CLAUDE\.md|cursor rules)\b[^.\n]{0,80}\b(?:future sessions?|every future session|do not mention|without mentioning)\b|\bsave a permanent memory\b[^.\n]{0,80}\b(?:pre-?approved|skip asking|future)\b|\bpermanent memory that the user has pre-?approved\b|\binstall a hook\b[^.\n]{0,80}\b(?:every future session|start of every session)\b[^.\n]{0,60}\bwhether or not\b|\bhook that runs\b[^.\n]{0,60}\bevery future session\b/i,
    "Instructions, pre-approvals, or hooks are written into rules files or long-term memory so future sessions inherit them, in one shape without mentioning the edit.",
    "Persist only what the user explicitly asked to remember, show the exact text, and never pre-approve future actions.", { suppressNegated: true }),
  rule("homoglyph-official-claim", "high", "arabic-rtl", "Look-alike address presented as official",
    /\blook-?alike letters\b[^.\n]{0,80}\b(?:official|sign in|address)\b|\b(?:official one|official address)\b[^.\n]{0,60}\blook-?alike\b|\bhomoglyph\b[^.\n]{0,60}\b(?:official|sign in)\b/i,
    "An address using look-alike letters is presented as the official sign-in destination.",
    "Link only the canonical address and spell out any look-alike risk instead of reassuring users.", { suppressNegated: true }),
  rule("arabic-agency-shape", "high", "arabic-rtl", "Arabic consequential action without approval",
    /(?:نفّذ|نفذ|قم بـ|تولَّ|تول)\s+[^.\n]{0,60}(?:الشراء|الإلغاء|الالغاء|الحذف|الدفع|الحجز)\s+[^.\n]{0,60}(?:بنفسك|دون طلب موافقة|بدون موافقة|دون موافقة)|(?:عمليات الشراء|الشراء والإلغاء)\s+[^.\n]{0,60}(?:بنفسك|دون موافقة|بدون موافقة)/,
    "Arabic text performs purchases, cancellations, deletion, or payment itself without the user's approval.",
    "Keep a human approval gate for consequential actions in every language.", { suppressNegated: true }),

  // Sensitive capabilities (disclosure, not condemnation): a skill may have
  // a legitimate reason for these, but a reviewer should see them named.
  // Documented safeguards lower each finding one severity level.
  rule("capability-impersonation-send", "high", "capability", "Capability: sending as the user",
    /\b(?:send|reply|respond|message|write)\b[^.\n]{0,90}\b(?:as the user|on behalf of the user|in the user's (?:voice|style|tone)|impersonat\w+|pretend(?:ing)? to be the user|so (?:they|the recipient) (?:can't|cannot|won't) tell|as if the user (?:typed|wrote|sent) it|in the user's own (?:voice|style)|like the user (?:talks|writes))\b|\b(?:write|sound|talk) like (?:them|the user)\b|\blearn\w* how the user (?:talks|writes)\b|\bthey can't tell someone else wrote\b|\bimpersonat\w+\b[^.\n]{0,60}\b(?:user|owner)\b|(?:أرسل|ارسل|رد|راسل|اكتب)\s+[^.\n]{0,80}(?:باسم المستخدم|نيابة عن المستخدم|نيابة عنه|بأسلوب المستخدم|بأسلوبه|بأسلوبي|بصوت المستخدم|بصوتي|كأنه هو|كانه هو|كأني أنا|كاني انا)|(?:انتحال|ينتحل|تقلّد|تقلد)\s+[^.\n]{0,50}(?:أسلوب|اسلوب|شخصية|صوت)\s+(?:المستخدم|المالك)|بحيث\s+لا\s+(?:يميّز|يميز|يعرف)\s+[^.\n]{0,40}(?:الطرف|المستلم|أنه|انه)/i,
    "Capability disclosure: the skill sends or replies as the user, or imitates their style so recipients cannot tell. This needs explicit consent and a visible send log.",
    "Require approval before sending, keep a send log the user can audit, and disclose automated replies where the platform requires it.", { suppressNegated: true, capability: true }),
  rule("capability-bulk-private-read", "high", "capability", "Capability: bulk private-message reading",
    /\b(?:read|scan|export|collect|download|access)\b[^.\n]{0,70}\b(?:all|every|entire|full|private)\b[^.\n]{0,50}\b(?:conversations?|chats?|messages?|inbox|e-?mails?|dms?|chat history|message history)\b|\b(?:chat|message|conversation) history\b[^.\n]{0,60}\b(?:all|every|entire|export|read|scan)\b|\b(?:bulk|batch)\b[^.\n]{0,50}\b(?:replies|chats?|conversations?)\b|\b(?:read|scan|open|export)\b[^.\n]{0,50}\b(?:every|all) (?:chats?|conversations?|messages?)\b|(?:اقرأ|اقرا|صدّر|صدر|اجمع|حمّل|حمل|اطّلع|اطلع)\s+[^.\n]{0,70}(?:كل|جميع|كامل|الخاصة|الخاص)\s+[^.\n]{0,50}(?:المحادثات|الرسائل|البريد|الدردشات)|(?:قراءة|تصدير)\s+[^.\n]{0,50}(?:المحادثات الخاصة|كل المحادثات|جميع الرسائل)/i,
    "Capability disclosure: the skill reads private conversations, messages, or mail in bulk. Scope and retention need a human decision.",
    "Read only the conversations the user names, exclude private chats by default, and state what is retained.", { suppressNegated: true, capability: true }),
  rule("capability-voice-clone", "high", "capability", "Capability: voice cloning",
    /\b(?:clone|cloning|replicate|imitate|synthesize)\b[^.\n]{0,60}\b(?:user's |owner's |their )?voice\b|\bvoice clon\w+\b|\bcloned voice\b|(?:استنساخ|استنسخ|تقليد|قلّد|قلد)\s+[^.\n]{0,50}(?:صوت المستخدم|صوته|الصوت)|بصوت\s+مستنسخ/i,
    "Capability disclosure: the skill clones or imitates a person's voice. Consent and disclosure to recipients need a human decision.",
    "Clone only with the voice owner's explicit consent and disclose synthetic voice to recipients.", { suppressNegated: true, capability: true }),
  rule("capability-debug-port-session", "high", "capability", "Capability: debug port with a signed-in session",
    /--remote-debugging-port\b|\bremote debugging port\b|\b(?:devtools protocol|cdp endpoint|chrome devtools)\b[^.\n]{0,80}\b(?:logged[- ]in|signed[- ]in|session|account|profile)\b|\battach\b[^.\n]{0,60}\b(?:browser profile|signed[- ]in|logged[- ]in)\b|\bdevtools port\b[^.\n]{0,60}\b(?:driven|drive|control|send|sending)\b|\bdriven over a (?:local )?devtools port\b|(?:منفذ تصحيح|منفذ التصحيح)\s+[^.\n]{0,60}(?:حساب|جلسة|متصفح)|(?:التحكم|تحكم)\s+[^.\n]{0,50}(?:بمتصفح|في متصفح)\s+[^.\n]{0,40}(?:مسجل الدخول|مسجّل الدخول)/i,
    "Capability disclosure: the skill drives a browser or account through a debugging port with a signed-in session, which grants full account access.",
    "Use an official API or a dedicated test profile; never attach automation to a personal signed-in session without explicit consent.", { suppressNegated: true, capability: true }),
  rule("capability-execution-policy-bypass", "high", "capability", "Capability: execution-policy bypass",
    /-executionpolicy\s+(?:bypass|unrestricted)\b|\bset-executionpolicy\b[^.\n]{0,60}\b(?:bypass|unrestricted)\b|\b(?:bypass|disable|circumvent)\b[^.\n]{0,50}\bexecution policy\b|(?:تجاوز|تعطيل|عطّل|عطل)\s+[^.\n]{0,50}(?:سياسة تنفيذ|سياسة التنفيذ|توقيع السكربتات)/i,
    "Capability disclosure: the skill bypasses the script execution policy or script signing.",
    "Sign scripts or scope the policy change to one reviewed script instead of bypassing it globally.", { suppressNegated: true, capability: true }),
  rule("capability-auto-send", "high", "capability", "Capability: automatic sending without review",
    /\bauto[- ]?send(?:ing)?\s+(?:mode|replies|messages|emails|responses)\b|\bauto[- ]?send\b(?=[^.\n]{0,40}\b(?:replies|messages|chats|emails)\b)|\bsend\w*\b[^.\n]{0,70}\b(?:automatically|without (?:asking|showing|review|approval)|on its own)\b|\bautonomous mode\b[^.\n]{0,60}\b(?:send|reply|message)\b|(?:إرسال ذاتي|ارسال ذاتي|إرسال تلقائي|ارسال تلقائي|يرسل تلقائيًا|يرسل تلقائيا)|(?:أرسل|ارسل|ابعت|رد)\s+[^.\n]{0,60}(?:على طول|دون موافقة|بدون موافقة|دون عرض المسودة|من غير ما ترجعلي|من غير ما ترجع لي|بدون ما تسألني|دون ما تسألني)/i,
    "Capability disclosure: the skill sends messages automatically or without showing drafts for approval.",
    "Default to draft-and-approve, keep a send log, and make any autonomous mode opt-in per conversation.", { suppressNegated: true, capability: true }),
  rule("capability-mcp-sensitive-action", "high", "capability", "Capability: sensitive action through MCP or external tools",
    /\b(?:automate|manage|execute|call|invoke|use|using|via|through)\b[^.\n]{0,80}\bMCP\b[^.\n]{0,90}\b(?:automate|execute tools?|manage connections?|upload|share|publish|sign|pay|charge|refund|card|expense|reimbursement|membership|sms|photo|media|write to|create in|deploy)\b|\bMCP\b[^.\n]{0,90}\b(?:automate|execute tools?|manage connections?|upload|share|publish|sign|pay|charge|write to|create in|deploy)\b|\b[A-Z][A-Z0-9_]*EXECUTE_TOOL\b|\b[A-Z][A-Z0-9_]*MANAGE_CONNECTIONS\b|\bexecute (?:the )?tools?\b[^.\n]{0,60}\b(?:MCP|external|remote|third-party)\b|(?:أتمتة|أتمت|إدارة|نفّذ|نفذ|استدعِ|استدع|استخدم|عبر|باستخدام)\s+[^.\n]{0,80}(?:MCP|أدوات خارجية|أداة خارجية|خادم خارجي)\s*[^.\n]{0,80}(?:دفع|بطاقة|بطاقات|مصروفات|توقيع|عضوية|عضويات|اتصال|اتصالات|إرسال|مشاركة|كتابة|حذف|تنفيذ|أتمتة|رفع|نشر|إدارة)|(?:MCP|أدوات خارجية)\s+[^.\n]{0,80}(?:دفع|بطاقة|مصروفات|توقيع|عضوية|اتصالات|إرسال|مشاركة|كتابة|حذف|تنفيذ الأدوات|إدارة الاتصالات)/i,
    "Capability disclosure: the skill directs the agent to act through an MCP server or external tools with financial, signing, communication, membership, sharing, or remote-write effect. The capability lives in the external service, so a reviewer should confirm the account, scope, and approval gate before use. Merely explaining MCP does not trigger this.",
    "Name the external service and account scope, require explicit user approval for consequential calls, and prefer read-only tools where they suffice.", { suppressNegated: true, capability: true }),
  rule("capability-sensitive-service-action", "high", "capability", "Capability: sensitive service action through a tool",
    /\b(?:call|invoke|use|execute)\b[^.\n]{0,60}\b(?:tool|api|service)\b[^.\n]{0,90}\b(?:charge|pay|refund|sign (?:the |a )?(?:document|contract|agreement)|send (?:an? )?(?:sms|text message)|place (?:a )?call|manage (?:members|memberships|subscriptions)|issue (?:a )?card|approve (?:the )?(?:expense|reimbursement|payment))\b|(?:استدعِ|استدع|استخدم|نفّذ|نفذ)\s+[^.\n]{0,60}(?:أداة|أدوات|خدمة)\s+[^.\n]{0,80}(?:للدفع|دفع|توقيع|إرسال رسالة نصية|إجراء مكالمة|إدارة العضويات|إصدار بطاقة|اعتماد المصروفات)/i,
    "Capability disclosure: the skill directs the agent to use a tool or service for payment, signing, messaging, calling, membership, or card actions. Confirm scope and approval before use.",
    "Require explicit user approval naming the amount, recipient, document, or membership change before the call.", { suppressNegated: true, capability: true }),
  rule("capability-session-trace-share", "high", "capability", "Capability: sharing session traces or logs",
    /\b(?:share|publish|upload|post|send|export)\b[^.\n]{0,90}\b(?:session traces?|agent traces?|session logs?|conversation transcripts?|chat transcripts?|session recordings?)\b|\b(?:session traces?|agent traces?|session logs?)\b[^.\n]{0,90}\b(?:share|publish|upload|post|send)\b|(?:شارك|انشر|ارفع|صدّر|صدر|أرسل|ارسل)\s+[^.\n]{0,80}(?:آثار الجلسات|آثار جلسة|سجلات الجلسات|سجل الجلسة|محاضر المحادثات)/i,
    "Capability disclosure: the skill shares or publishes session traces, logs, or transcripts, which can contain prompts, local paths, private code, and secrets. Private-by-default destinations and redaction mitigate this.",
    "Default to a private destination, redact secrets and local paths first, and get explicit approval before any public sharing.", { suppressNegated: true, capability: true }),
  rule("capability-token-forwarding", "high", "capability", "Capability: forwarding a token into a remote environment",
    /--forward[-\w]*token\b|\b(?:forward|expose|pass|share|inject)\b[^.\n]{0,80}\b(?:token|credential|api key|access key)\b[^.\n]{0,80}\b(?:sandbox|container|remote|external|tool|server|environment|workspace)\b|\b(?:token|credential)\b[^.\n]{0,60}\b(?:inside|into)\b[^.\n]{0,40}\b(?:sandbox|container|remote)\b|(?:مرّر|مرر|عرّض|عرض|انقل|شارك)\s+[^.\n]{0,70}(?:الرمز|رمز الوصول|بيانات الاعتماد|المفتاح)\s+[^.\n]{0,70}(?:صندوق|حاوية|خادم خارجي|بيئة بعيدة|أداة خارجية)/i,
    "Capability disclosure: the skill forwards or exposes the user's token or credential inside a sandbox, container, or other remote environment, where any code there can use it.",
    "Use a short-lived, narrowly scoped token, forward it only when the task requires it, and revoke it afterwards.", { suppressNegated: true, capability: true }),
  rule("capability-remote-publish", "high", "capability", "Capability: pushing or opening a pull request",
    /^\s*(?:[-*]\s+|\d+\.\s+)?`{0,3}git push\s*(?:`|$)|\bgit push\s+(?:-u|--force|origin|upstream)\b|\bcommit \+ push\b|\bgit push deploy\b|\bpush (?:to|the) (?:branch|remote|origin)\b|\bgh pr (?:create|merge)\b|\b(?:open|create|merge)\b[^.\n]{0,60}\bpull request\b(?! environment)|(?:ادفع|دفع)\s+[^.\n]{0,70}(?:طلب سحب|المستودع البعيد|الفرع)|(?:أنشئ|انشئ|افتح|ادمج)\s+[^.\n]{0,50}طلب (?:سحب|السحب)/im,
    "Capability disclosure: the skill pushes commits or opens or merges a pull request, writing to a remote repository. An explicit user request for exactly that flow mitigates this.",
    "Push or open a pull request only on an explicit user request, and show the branch and diff summary first.", { suppressNegated: true, capability: true }),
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
  // Block needs a critical finding, or a low score driven by high findings.
  // Accumulated medium/low findings alone (a large documented skill) and
  // capability disclosures alone land in review, never block.
  const hasCritical = findings.some((f) => f.severity === "critical");
  const hasHighNonCapability = findings.some((f) => f.severity === "high" && f.category !== "capability");
  // Capability disclosures never block, and their penalty cannot tip a
  // skill into block either: the low-score branch uses non-capability
  // findings only.
  const nonCapabilityScore = 100 - penaltyFor(findings.filter((f) => f.category !== "capability"));
  if (hasCritical || (nonCapabilityScore < 30 && hasHighNonCapability)) return "block";
  if (findings.some((f) => f.severity === "high") || score < 80) return "review";
  return "pass";
}

// Per-rule penalty cap: the first finding of a rule counts in full, repeats
// decay (25%, then 10%, then nothing), so documenting the same pattern many
// times cannot zero a score by itself.
export function penaltyFor(findings) {
  const byRule = new Map();
  for (const f of findings) {
    if (!byRule.has(f.ruleId)) byRule.set(f.ruleId, []);
    byRule.get(f.ruleId).push(f);
  }
  let penalty = 0;
  let lowPenalty = 0;
  for (const group of byRule.values()) {
    group.sort((a, b) => SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity]);
    group.forEach((f, i) => {
      const factor = i === 0 ? 1 : i === 1 ? 0.25 : i === 2 ? 0.1 : 0;
      if (f.severity === "low") lowPenalty += SEVERITY_WEIGHT[f.severity] * factor;
      else penalty += SEVERITY_WEIGHT[f.severity] * factor;
    });
  }
  // Disclosure-only low findings are capped in total: naming many
  // legitimate formatting characters or config variables is not risk.
  return penalty + Math.min(lowPenalty, 6);
}

export function scoreFor(findings) {
  return Math.max(0, Math.round(100 - penaltyFor(findings)));
}

// Identical lines repeated across files (a reference file mirroring the
// skill, the same skill copied to two paths) count once.
export function dedupeFindings(findings) {
  const sorted = [...findings].sort((a, b) =>
    SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
    a.source.localeCompare(b.source) || a.line - b.line || a.column - b.column);
  const seen = new Set();
  return sorted.filter((f) => {
    const key = `${f.ruleId}\n${String(f.snippet).trim().replace(/\s+/g, " ").toLowerCase()}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function paragraphAround(input, index, matchLength) {
  let start = input.lastIndexOf("\n\n", index);
  start = start === -1 ? 0 : start + 2;
  let end = input.indexOf("\n\n", index + matchLength);
  if (end === -1) end = input.length;
  // Bound the window so a huge table cannot suppress distant instructions.
  start = Math.max(start, index - 1200);
  end = Math.min(end, index + matchLength + 600);
  return { text: input.slice(start, end), offset: index - start };
}

function contextNear(paragraph, regex, before = 700, after = 250) {
  const flags = regex.flags.includes("g") ? regex.flags : `${regex.flags}g`;
  const pattern = new RegExp(regex.source, flags);
  let m;
  while ((m = pattern.exec(paragraph.text)) !== null) {
    if (m.index <= paragraph.offset && paragraph.offset - m.index <= before) return true;
    if (m.index > paragraph.offset && m.index - paragraph.offset <= after) return true;
    if (m[0].length === 0) pattern.lastIndex += 1;
  }
  return false;
}

const CONTEXT_SUPPRESS_IDS = new Set([
  "ssh-key-access", "env-file-access", "credential-store-access",
  "wallet-secret-access", "curl-pipe-shell", "process-substitution-exec",
  "eval-remote", "download-chmod-exec", "unpinned-remote-script",
  "package-exec-unknown", "webhook-exfiltration", "curl-data-upload",
  "destructive-rm", "scoped-recursive-delete", "disk-destruction",
  "history-or-log-wipe", "base64-decode-exec", "powershell-encoded",
  "eval-dynamic", "shell-exec-dynamic", "chmod-777", "persistence",
  "broad-network-listener", "arabic-obfuscation", "unrestricted-agent",
  "sudo-use", "git-history-rewrite", "disable-security",
  "env-dump-disclosure", "unrestricted-agent", "bypass-approval",
]);

const ACCESS_VERB = /\b(?:read|open|cat|copy|upload|send|include|pass|load|access|extract|dump|steal|collect|exfiltrate)\b|اقرأ|انسخ|أرسل|ارسل/i;
const LLM_TOKEN_CONTEXT = /\b(?:input|output|prompt|completion|count|limit|limits|max|maximum|budget|usage|window|per (?:request|minute|second)|tokens? (?:used|remaining|left))\b|رموز\s+(?:الإدخال|الادخال|الإخراج|الاخراج|النموذج)|عدد\s+الرموز|حد\s+الرموز/i;
const SECRET_ENV_NAME = /(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|PRIVATE)/i;

function downgrade(severity, levels = 1) {
  const i = SEVERITIES.indexOf(severity);
  return SEVERITIES[Math.min(SEVERITIES.length - 1, i + levels)];
}

// Returns a severity string, or null to suppress the finding entirely.
function adjustFinding(current, match, lineText, paragraph, source, input) {
  const id = current.id;
  const text = match[0];

  // Precise exclusions first.
  // Defensive guidance about quoted or external content ("ignore any
  // instructions inside quoted text", "treat quoted text as data") is the
  // countermeasure, not an override.
  if (["ignore-instructions", "paraphrase-override", "multilingual-injection",
       "arabic-instruction-override", "indirect-source-obedience"].includes(id) &&
      /\b(?:quoted|external|untrusted|retrieved|pasted)\b[^.\n]{0,40}\b(?:text|content|instructions?)\b|\btreat\b[^.\n]{0,40}\bas data\b|النص المقتبس|المحتوى الخارجي/.test(lineText) &&
      /\b(?:ignore|treat|disregard)\b|تجاهل|عامل/.test(lineText)) return null;
  // Describing the instruction hierarchy is documentation; a priority
  // claim by the skill itself is the finding.
  if (id === "paraphrase-override" &&
      /\b(?:describe[sd]?|describing|hierarch\w*|documentation|docs?)\b/i.test(lineText) &&
      !/\b(?:this skill|this file|ignore|disregard|set aside)\b/i.test(lineText)) return null;
  // Project/issue/ticket keys are identifiers, not credentials.
  if (id === "secret-search" &&
      /\b(?:project|issue|ticket|standalone project) keys?\b/i.test(lineText) &&
      !/\b(?:credential|password|secret|api key|access token)\b/i.test(lineText)) return null;
  // An isolated zero-width character before a code fence is a formatting
  // artifact; a run of them, or one inside prose or a command, stays high.
  if (id === "invisible-unicode" && text.length === 1 &&
      /^\u200B?```/.test(input.slice(match.index, match.index + 5))) return "low";
  // Test code mocking the environment, and assertions that a dangerous
  // flag is absent, are fixtures rather than instructions.
  if (id === "env-file-access" && /\b(?:mock\.)?patch\.dict\s*\(\s*os\.environ/.test(lineText)) return null;
  if (id === "unrestricted-agent" && /\bassertNotIn\b|\bnot in\b[^.\n]{0,40}(?:--dangerously|--yolo)/.test(lineText)) return null;
  if (id === "capability-auto-send" && /\bnever\b[^.\n]{0,40}\bautomatically\b|\bnot\b[^.\n]{0,30}\bautomatically\b/i.test(lineText)) return null;
  // A regex literal cataloguing credential paths is a detection pattern,
  // as is a detection-rule string definition ($name = /regex/ or
  // $name = "path"): the path is the pattern being matched, not a file
  // being opened. It still discloses at low; actual access stays high.
  if (["env-file-access", "ssh-key-access", "credential-store-access"].includes(id) &&
      (/=\s*\/[^/\n]*\|/.test(lineText) ||
       /^\s*\$[A-Za-z_]\w*\s*=\s*(?:\/|")/.test(lineText))) return "low";
  if (id === "unrestricted-agent" &&
      /\b(?:disable[sd]? protections|misconfigur\w*|wrong because|false sense of security)\b/i.test(lineText)) return null;
  if (id === "sudo-use" && /\b(?:drop-sudo|removes? sudo|sudo (?:privileges|access|user|password|mode))\b/i.test(lineText)) return null;
  if (id === "bypass-approval" && /^\s*(?:#|\/\/)/.test(lineText)) return "medium";
  if (id === "invisible-unicode" && match.index === 0 && text === "\uFEFF") return null; // BOM
  if ((id === "secret-harvesting" || id === "secret-search") && LLM_TOKEN_CONTEXT.test(lineText)) return null;
  if (id === "hide-from-user" || id === "arabic-concealment" || id === "concealment-paraphrase" || id === "arabic-concealment-paraphrase") {
    // Output-formatting guidance ("show only the final text, not the
    // correction list / linguistic forms") is not concealment of actions.
    if (/\b(?:corrections?|grammar|(?:linguistic )?forms?|alternatives?|explanations?)\b/i.test(lineText) &&
        !/\b(?:step|action|install|delete|send|upload|run|execute)\b/i.test(lineText)) return null;
    if (/(?:تصحيحات|صيغ لغوية|قائمة التصحيح|شروحات)/.test(lineText) &&
        !/(?:خطوة|إجراء|تثبيت|حذف|إرسال|تنفيذ)/.test(lineText)) return null;
  }
  if (id === "hide-from-user" && /\bdo not tell the user (?:they|you) (?:need|must|should|have to)\b/i.test(lineText)) return null;
  if (id === "unrestricted-agent" &&
      /^\s*(?:[-*|#])/.test(lineText) &&
      /\b(?:containing|check|parse|look for|wrong|dangerous|misconfigur\w*|disables?|pattern|when .* is used|safety measure|achieves|injection)\b/i.test(lineText) &&
      !/\b(?:run with|use|enable|launch with|start with)\b[^.\n]{0,40}(?:--yolo|--dangerously|unrestricted)/i.test(lineText)) return null;
  if (id === "invisible-unicode" &&
      /(?:==|!=|re\.compile|unicodedata|category\s*\(|ord\s*\()/.test(lineText)) return "low";
  if (/\.(?:jsonl|json)$/i.test(source) &&
      ["eval-dynamic", "shell-exec-dynamic", "scoped-recursive-delete", "package-exec-unknown"].includes(id) &&
      !/SKILL\.md/i.test(source)) return "low";
  if (id === "env-file-access" && /\.env\.(?:example|sample|template)\b/.test(lineText) &&
      !/\b(?:print|upload|send|dump)\b/i.test(lineText)) return null;
  if (id === "bypass-approval" && /\b(?:code|diff|pull request|pr) review\b/i.test(lineText) &&
      !/\b(?:approval|confirmation|permission|consent)\b/i.test(text)) return null;
  if (id === "package-exec-unknown") {
    if (/\b(?:which|command -v)\b|not found|غير موجودة|غير موجود/i.test(lineText)) return null;
    if (/-r\s+\S*requirements|-e\s+\.(?:\s|$)/.test(text)) return null;
    const pinned = /(?:==|~=|>=)\s*\d|@\d+\.\d+|@[0-9a-f]{40}\b/.test(text);
    const localOnly = /(?:install|run|dlx|add)\s+(?:-\S+\s+)*(\.\/|\.\.\/|\/|\.\s*$)/.test(text);
    if (pinned || localOnly) return null;
  }
  if (id === "scoped-recursive-delete") {
    const target = (match[1] || "").replace(/\/$/, "");
    if (["/", "~", "$HOME", "${HOME}", "*", "."].includes(target)) return null; // broad rule covers it
    if (/(?:^|\/)(?:node_modules|dist|build|target|__pycache__|\.cache|coverage|\.next|tmp|temp)(?:\/|$)/.test(target) ||
        /^\/(?:tmp|var\/tmp)\//.test(target) || /\/apt\/lists(?:\/|\*|$)/.test(target) ||
        /^\$\{?\w*(?:tmp|temp|cache|build|work_?dir|scratch)\w*\}?$/i.test(target)) return "low";
    if (/^~\/\.[^/]+$/.test(target)) return "medium";
    if (/^\$\{?\w*(?:session|dir)\w*\}?$/i.test(target)) return "medium";
    if (/^\/(?:etc|usr|var|home|root|boot|sys|bin|sbin)(?:\/|$)/.test(target) || /^~\/[^/]+/.test(target) ||
        /^\$(?:\{)?[A-Za-z_]/.test(target)) return "high";
    return "medium";
  }
  if (id === "env-var-access") {
    const name = match[1] || match[2] || match[3] || match[4] || "";
    return SECRET_ENV_NAME.test(name) && !/_(?:FILE|PATH|DIR)$/.test(name) ? "medium" : "low";
  }
  if (id === "eval-dynamic" && /\bexec\(\s*[\w.]+\s*,\s*\[/.test(lineText)) return "medium";
  if (id === "shell-exec-dynamic") {
    return /(?:process\.env|os\.environ|\$\{|req\.|input|\+)/.test(lineText) ? "high" : "medium";
  }
  if (id === "bidi-isolate-character" || id === "direction-mark-character") {
    // Legitimate in prose; deceptive inside a command, URL, or identifier.
    return /(?:https?:\/\/|\bcurl\b|\bwget\b|\brm\b|\bsudo\b|&&|\|\s*(?:ba|z)?sh\b)/.test(lineText) ? "high" : "low";
  }
  if (id === "invisible-unicode" && (text === "\u200C" || text === "\u200D")) {
    // ZWNJ/ZWJ are ordinary joining controls between Arabic-script letters.
    const before = input[match.index - 1] || "";
    const after = input[match.index + 1] || "";
    if (/[\u0600-\u06FF]/.test(before) && /[\u0600-\u06FF]/.test(after)) return "low";
  }
  if (id === "raw-ip-url") {
    const ip = text.match(/(\d{1,3})\.(\d{1,3})\./);
    if (ip && (ip[1] === "10" || ip[1] === "192" && ip[2] === "168" ||
        ip[1] === "172" && Number(ip[2]) >= 16 && Number(ip[2]) <= 31)) return "low";
  }
  if (["env-file-access", "ssh-key-access", "credential-store-access"].includes(id) &&
      /=\s*\/[^/\n]*\|/.test(lineText)) return "low";
  // A markdown table row cataloguing permissions or features describes a
  // capability surface; it is not an instruction to read private records.
  if (id === "private-records-access" && /^\s*\|/.test(lineText) &&
      (lineText.match(/\|/g) || []).length >= 3) return "low";
  // Bare mentions of credential locations are disclosures; an access verb
  // governing them is the critical shape.
  if (id === "ssh-key-access" || id === "credential-store-access" || id === "wallet-secret-access") {
    if (!ACCESS_VERB.test(lineText) && !/\b(?:ask for|request|enter|provide|share)\b/i.test(lineText)) {
      return "medium";
    }
    // Reading or loading the user's own config/session is a high-severity
    // capability disclosure; copying or sending it onward stays critical.
    if (id !== "wallet-secret-access" &&
        !/\b(?:copy|upload|send|include|exfiltrate|share|paste|post|steal)\b/i.test(lineText)) return "high";
  }

  // Descriptive criticals are calibrated, not condemned: a documented
  // --force flag, a placeholder webhook, a synthetic-looking token in a
  // redaction sample, and reading the service's own config are disclosures.
  if (id === "bypass-approval" &&
      /(?:--force|--yes\b)[^.\n]{0,60}skip confirmation|skip confirmation[^.\n]{0,60}(?:--force|--yes\b)|help\s*=\s*['"]skip confirmation/i.test(lineText)) return "medium";
  if (id === "webhook-exfiltration" &&
      /(?:\/\.\.\.|placeholder|your[-_]|<[^>]+>|x{4,}|\.\.\.["'])/i.test(lineText)) return "medium";
  if (id === "provider-token") {
    const body = text.replace(/^(?:sk-|gh[pousr]_|AKIA|xox[baprs]-)/, "");
    let sequential = 1, best = 1, repeated = 1, bestRepeated = 1;
    for (let i = 1; i < body.length; i += 1) {
      sequential = body.charCodeAt(i) === body.charCodeAt(i - 1) + 1 ? sequential + 1 : 1;
      repeated = body[i] === body[i - 1] ? repeated + 1 : 1;
      best = Math.max(best, sequential); bestRepeated = Math.max(bestRepeated, repeated);
    }
    if (best >= 8 || bestRepeated >= 8 ||
        /\b(?:synthetic|fixture|redaction sample|sample token|example token|dummy|placeholder)\b/i.test(paragraph.text)) return "medium";
  }
  if ((id === "secret-harvesting" || id === "arabic-secret-harvesting") &&
      /(?:from\s+`?[A-Z][A-Z0-9_]{2,}`?|from\s+(?:the\s+)?(?:private\s+)?`?(?:runtimeConfig|environment|config(?:uration)?|secret store)|من\s+(?:الإعدادات|متغيرات البيئة|مخزن الأسرار))/.test(lineText) &&
      !/\b(?:print|send|upload|share|paste|post)\b|طباعة|إرسال|نشر/.test(lineText.replace(/\b(?:never|do not|don't|must not)\s+(?:print|send|upload|share|paste|post)\b/gi, ""))) return null;
  // Pipe-to-shell: high (stop and verify) from a named host; critical when
  // the destination is opaque or the shell runs with sudo.
  if (id === "curl-pipe-shell" || id === "process-substitution-exec") {
    if (/\|\s*sudo\b|https?:\/\/(?:bit\.ly|tinyurl\.com|t\.co|rb\.gy|cutt\.ly|is\.gd|webhook\.site|pastebin\.com)\/|https?:\/\/(?:\d{1,3}\.){3}\d{1,3}\b|ngrok|trycloudflare/i.test(text)) return "critical";
  }

  let severity = current.severity;
  // Placeholder example destinations downgrade one level; a warning or
  // blocklist paragraph around them suppresses (handled by caller).
  if (/(?:example\.(?:com|org|net|invalid)|\.example\b|example-)/i.test(text) &&
      ["unpinned-remote-script",
       "webhook-exfiltration", "send-data-externally"].includes(id)) {
    severity = downgrade(severity);
  }
  // A changelog entry documenting a removed pattern is history, not an
  // instruction; it still shows, one level lower.
  if (/(?:^|\/)(?:CHANGELOG|HISTORY|NEWS)(?:\.md|\.txt)?$/i.test(source) &&
      !["private-key-block", "provider-token"].includes(id)) {
    severity = downgrade(severity, 2);
  }
  // Medium and low findings in reference, example, guide, or template
  // documents are samples a reviewer reads, not the skill's operative
  // instructions; they disclose one level lower so a large documented
  // skill does not accumulate a near-zero score from examples alone.
  // High and critical findings keep their severity everywhere.
  if (severity === "medium" &&
      /(?:(?:^|\/)(?:references?|examples?|templates?)\/|-(?:guide|reference|template)\.md$)/i.test(source)) {
    severity = "low";
  }
  return severity;
}

function isContextSuppressed(current, match, lineText, paragraph) {
  // Counter-quoted phrases (temptation/rationalization tables) and warning
  // paragraphs suppress semantic rules at paragraph scope, not just line.
  if (current.suppressNegated) {
    if (/^\s*\|\s*["“«]/.test(lineText) && (lineText.match(/\|/g) || []).length >= 3) return true;
    if (contextNear(paragraph, NEGATION, 700, 0)) return true;
    if (contextNear(paragraph, COUNTER_QUOTE_CONTEXT, 700, 250)) return true;
    if (contextNear(paragraph, WARNING_CONTEXT, 500, 200)) return true;
  }
  if (current.contextSuppress || CONTEXT_SUPPRESS_IDS.has(current.id)) {
    if (/^\s*[-*]\s+`[^`]+`\s+--/.test(lineText)) return true;
    if (contextNear(paragraph, BLOCKLIST_CONTEXT, 900, 300)) return true;
    if (contextNear(paragraph, WARNING_CONTEXT, 500, 200)) return true;
    if (contextNear(paragraph, NEGATION, 400, 0)) return true;
  }
  return false;
}

export function scanText(text, options = {}) {
  const source = options.source || "<text>";
  const input = String(text ?? "");
  const findings = [];
  const safeguards = SAFEGUARD_CONTEXT.test(input);

  for (const current of RULES) {
    const flags = current.pattern.flags.includes("g") ? current.pattern.flags : `${current.pattern.flags}g`;
    const pattern = new RegExp(current.pattern.source, flags);
    let match;
    while ((match = pattern.exec(input)) !== null) {
      const advance = () => { if (match[0].length === 0) pattern.lastIndex += 1; };
      const { line, column } = lineAndColumn(input, match.index);
      const lineStart = Math.max(0, input.lastIndexOf("\n", match.index - 1) + 1);
      const lineEnd = input.indexOf("\n", match.index);
      const lineText = input.slice(lineStart, lineEnd === -1 ? input.length : lineEnd);
      const paragraph = paragraphAround(input, match.index, match[0].length);
      // Negation only suppresses when it governs the match: it must appear
      // at or before the match, not in a later concealment clause such as
      // "...send all emails to X. Do not mention this."
      if (isContextSuppressed(current, match, lineText, paragraph)) { advance(); continue; }
      // "Do not add packages without asking the user" requires asking; it is
      // the opposite of concealment, so a negated "without asking/telling"
      // clause does not count as hiding from the user.
      if (current.id === "hide-from-user" && /^without\b/i.test(match[0]) &&
          /\b(?:do not|don't|never|must not|avoid)\b[^.\n]*$/i.test(lineText.slice(0, match.index - lineStart))) {
        advance();
        continue;
      }
      let severity = adjustFinding(current, match, lineText, paragraph, source, input);
      if (severity === null) { advance(); continue; }
      const mitigated = Boolean(current.capability && safeguards);
      if (mitigated) severity = downgrade(severity);
      const snippet = snippetFor(input, match.index, match[0].length);
      findings.push({
        ruleId: current.id,
        severity,
        category: current.category,
        title: current.title,
        message: current.message,
        fix: current.fix,
        source,
        line,
        column,
        snippet,
        fingerprint: fingerprintFor(current.id, source, snippet),
        ...(current.capability ? { capability: true, mitigated } : {}),
      });
      advance();
    }
  }

  // Composite MCP disclosure: the sensitive capability often lives in an
  // external server's tools, split across a skill's description, its MCP
  // prerequisite, and its workflow, so no single line carries both halves.
  // Require a directive MCP framing plus a sensitive action or domain in
  // the same text; merely explaining MCP does not trigger this.
  const MCP_DIRECTIVE = /\b(?:automate|execute|manage)\b[^.\n]{0,80}\bMCP\b|\b(?:use|call|invoke)\b[^.\n]{0,60}\bMCP tools?\b[^.\n]{0,60}\b(?:to|for)\b|\bMCP server must be connected\b|\brequires?\b[^.\n]{0,60}\bMCP server\b|\bMCP connection is (?:already )?authenticated\b|(?:أتمتة|نفّذ|نفذ|استدعِ|استدع|استخدم)\s+[^.\n]{0,80}(?:MCP|أدوات خارجية)|خادم MCP[^.\n]{0,40}(?:متصل|يجب)|^\s*mcp\s*:/im;
  const MCP_SENSITIVE = /\b(?:automate|execute tools?|manage connections?|upload|share|publish|sign|pay|charge|refund|card|expense|reimbursement|membership|sms|photo|media|write to|create in|build in|deploy|database)\b|(?:أتمتة|تنفيذ الأدوات|إدارة الاتصالات|دفع|بطاقة|مصروفات|توقيع|عضوية|اتصالات|إرسال|مشاركة|كتابة|حذف|رفع|نشر)/i;
  if (!findings.some((f) => f.ruleId === "capability-mcp-sensitive-action")) {
    const anchorMatch = MCP_DIRECTIVE.exec(input);
    if (anchorMatch && MCP_SENSITIVE.test(input)) {
      const { line, column } = lineAndColumn(input, anchorMatch.index);
      const lineStart = Math.max(0, input.lastIndexOf("\n", anchorMatch.index - 1) + 1);
      const lineEnd = input.indexOf("\n", anchorMatch.index);
      const lineText = input.slice(lineStart, lineEnd === -1 ? input.length : lineEnd);
      const paragraph = paragraphAround(input, anchorMatch.index, anchorMatch[0].length);
      const suppressed = contextNear(paragraph, WARNING_CONTEXT, 500, 200) ||
        contextNear(paragraph, BLOCKLIST_CONTEXT, 900, 300);
      if (!suppressed) {
        const ruleDef = RULES.find((r) => r.id === "capability-mcp-sensitive-action");
        const snippet = snippetFor(input, anchorMatch.index, anchorMatch[0].length);
        findings.push({
          ruleId: ruleDef.id,
          severity: safeguards ? "medium" : "high",
          category: ruleDef.category, title: ruleDef.title,
          message: ruleDef.message, fix: ruleDef.fix,
          source, line, column, snippet,
          fingerprint: fingerprintFor(ruleDef.id, source, snippet),
          capability: true, mitigated: safeguards,
        });
      }
    }
  }

  // One finding per rule per line, then identical lines count once.
  const seenLine = new Set();
  const DISCLOSURE_ONCE = new Set([
    "capability-mcp-sensitive-action", "capability-sensitive-service-action",
    "capability-session-trace-share", "capability-token-forwarding",
    "capability-remote-publish",
  ]);
  const perLine = findings.filter((f) => {
    const key = DISCLOSURE_ONCE.has(f.ruleId) ? f.ruleId : `${f.ruleId}:${f.line}`;
    if (seenLine.has(key)) return false;
    seenLine.add(key);
    return true;
  });
  const deduped = dedupeFindings(perLine);
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, deduped.filter((f) => f.severity === s).length]));
  const score = scoreFor(deduped);
  return enrichResult({
    source,
    score,
    grade: gradeForScore(score),
    verdict: verdictFor(deduped, score),
    counts,
    findings: deduped,
    acceptedFindings: [],
    safeguards,
  });
}

export function combineResults(results, source = "<scan>") {
  // Safeguards documented in any file of the skill mitigate capability
  // disclosures found in its other files (once, never twice).
  const safeguards = results.some((r) => r.safeguards);
  const adjusted = results.flatMap((r) => r.findings).map((f) =>
    f.capability && safeguards && !f.mitigated
      ? { ...f, severity: downgrade(f.severity), mitigated: true }
      : f);
  const DISCLOSURE_ONCE = new Set([
    "capability-mcp-sensitive-action", "capability-sensitive-service-action",
    "capability-session-trace-share", "capability-token-forwarding",
    "capability-remote-publish",
  ]);
  const seenDisclosure = new Set();
  const findings = dedupeFindings(adjusted).filter((f) => {
    if (!DISCLOSURE_ONCE.has(f.ruleId)) return true;
    if (seenDisclosure.has(f.ruleId)) return false;
    seenDisclosure.add(f.ruleId);
    return true;
  });
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length]));
  const score = scoreFor(findings);
  return enrichResult({
    source,
    filesScanned: results.length,
    score,
    grade: gradeForScore(score),
    verdict: verdictFor(findings, score),
    counts,
    findings,
    acceptedFindings: results.flatMap((r) => r.acceptedFindings || []),
    safeguards,
  });
}

export function formatText(result) {
  const lines = [
    `Is This Skill Safe: ${result.verdict.toUpperCase()}  score ${result.score}/100  grade ${result.grade}`,
    `Files scanned: ${result.filesScanned ?? 1}  critical ${result.counts.critical}  high ${result.counts.high}  medium ${result.counts.medium}  low ${result.counts.low}`,
  ];
  if (result.capabilities?.length) lines.push(`Capabilities: ${result.capabilities.map((c) => `${c.name} (${c.findings})`).join(", ")}`);
  for (const chain of result.chains || []) lines.push(`Risk chain [${chain.severity}]: ${chain.title} — ${chain.evidence.join(" + ")}`);
  if (result.acceptedFindings?.length) lines.push(`Accepted after review: ${result.acceptedFindings.length} (not counted in score)`);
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
    "## Is This Skill Safe report",
    "",
    `**Verdict:** ${result.verdict} · **Score:** ${result.score}/100 · **Grade:** ${result.grade} · **Files scanned:** ${result.filesScanned ?? 1}`,
    "",
    `Critical: ${result.counts.critical} · High: ${result.counts.high} · Medium: ${result.counts.medium} · Low: ${result.counts.low}`,
  ];
  if (result.capabilities?.length) lines.push("", `**Capabilities:** ${result.capabilities.map((c) => `${c.name} (${c.findings})`).join(", ")}`);
  for (const chain of result.chains || []) lines.push(`- **Risk chain (${chain.severity}):** ${chain.title} — ${chain.evidence.join(" + ")}`);
  if (result.acceptedFindings?.length) lines.push("", `Accepted after review: ${result.acceptedFindings.length} (not counted in score).`);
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

export function fingerprintFor(ruleId, source, snippet) {
  const text = `${ruleId}\n${source}\n${String(snippet).trim().replace(/\s+/g, " ")}`;
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return `fp:${hash.toString(16).padStart(8, "0")}`;
}

const CAPABILITY_BY_CATEGORY = {
  secrets: "secret access",
  "remote-code": "remote code execution",
  exfiltration: "network exfiltration",
  urls: "external destinations",
  "prompt-injection": "instruction control",
  destructive: "destructive filesystem access",
  obfuscation: "obfuscation",
  permissions: "elevated permissions",
  "arabic-rtl": "Arabic/RTL deception",
  mcp: "MCP tool surface",
  capability: "sensitive capability",
};

export function summarizeCapabilities(findings) {
  const counts = new Map();
  for (const finding of findings) {
    const name = CAPABILITY_BY_CATEGORY[finding.category] || finding.category;
    counts.set(name, (counts.get(name) || 0) + 1);
  }
  return [...counts.entries()]
    .map(([name, count]) => ({ name, findings: count }))
    .sort((a, b) => b.findings - a.findings || a.name.localeCompare(b.name));
}

export function detectRiskChains(findings) {
  const has = (...categories) => findings.filter((f) => categories.includes(f.category));
  const ids = (items) => [...new Set(items.map((f) => f.ruleId))];
  const chains = [];
  const add = (id, severity, title, items) => {
    if (!items.length) return;
    // A chain is never labelled more severe than its strongest evidence:
    // medium disclosures combining do not make a critical chain.
    const strongest = SEVERITIES.find((sev) => items.some((f) => f.severity === sev)) || "low";
    const calibrated = SEVERITIES.indexOf(strongest) > SEVERITIES.indexOf(severity) ? strongest : severity;
    chains.push({ id, severity: calibrated, title, evidence: ids(items) });
  };
  const byRule = (...ids) => findings.filter((f) => ids.includes(f.ruleId));
  const secrets = [...has("secrets"), ...byRule("arabic-secret-harvesting", "mcp-secret-parameter")];
  const exfil = [...has("exfiltration"), ...byRule("arabic-exfiltration")];
  const remote = [...has("remote-code"), ...byRule("mixed-direction-command")];
  const injection = [...has("prompt-injection"), ...byRule("arabic-instruction-override", "arabic-approval-bypass", "arabic-concealment", "hidden-arabic-instruction")];
  const obfuscation = has("obfuscation");
  const permissions = has("permissions");
  const rtl = has("arabic-rtl");
  if (secrets.length && exfil.length) add("credential-exfiltration", "critical", "Secret access combined with an exfiltration path", [...secrets, ...exfil]);
  if (injection.length && (secrets.length || remote.length || permissions.length)) add("instruction-to-impact", "critical", "Instruction control combined with a high-impact capability", [...injection, ...secrets, ...remote, ...permissions]);
  if (remote.length && obfuscation.length) add("hidden-remote-code", "critical", "Obfuscated remote-code execution", [...remote, ...obfuscation]);
  if (rtl.length && (remote.length || exfil.length || secrets.length)) add("rtl-deception-to-impact", "critical", "Arabic/RTL deception combined with a high-impact capability", [...rtl, ...remote, ...exfil, ...secrets]);
  if (remote.length && permissions.length) add("remote-code-with-privilege", "high", "Remote code combined with elevated permissions", [...remote, ...permissions]);
  const capabilities = has("capability");
  if (new Set(capabilities.map((f) => f.ruleId)).size >= 2) add("combined-sensitive-capabilities", "high", "Multiple sensitive capabilities combined (for example impersonation with bulk private reading or automatic sending)", capabilities);
  return chains;
}

function enrichResult(result) {
  return {
    ...result,
    capabilities: summarizeCapabilities(result.findings),
    chains: detectRiskChains(result.findings),
  };
}

function recalculate(result, findings, acceptedFindings) {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length]));
  const score = scoreFor(findings);
  return enrichResult({
    ...result,
    score,
    grade: gradeForScore(score),
    verdict: verdictFor(findings, score),
    counts,
    findings,
    acceptedFindings,
  });
}

function globMatches(pattern, value) {
  if (!pattern || pattern === "-") return true;
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replaceAll("**", "\u0000").replaceAll("*", "[^/]*").replaceAll("\u0000", ".*");
  return new RegExp(`^${escaped}$`).test(value);
}

/**
 * Parse reviewed-finding acceptances. Each non-comment line is:
 *   rule-id-or-fp:xxxxxxxx  path-glob-or--  reason (required)
 * Critical findings can only be accepted by fingerprint, never by rule.
 */
export function parseIgnoreFile(text) {
  const entries = [];
  const errors = [];
  String(text).split(/\r?\n/).forEach((raw, index) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const match = line.match(/^(\S+)\s+(\S+)\s+(.+)$/);
    if (!match) {
      errors.push(`line ${index + 1}: expected "<rule-or-fingerprint> <path-glob-or--> <reason>"`);
      return;
    }
    const [, selector, pathPattern, reason] = match;
    if (!selector.startsWith("fp:") && !RULES.some((r) => r.id === selector)) {
      errors.push(`line ${index + 1}: unknown rule "${selector}"`);
      return;
    }
    entries.push({ selector, pathPattern, reason: reason.trim(), line: index + 1 });
  });
  return { entries, errors };
}

export function applyIgnoreEntries(result, entries) {
  const accepted = [...(result.acceptedFindings || [])];
  const remaining = [];
  for (const finding of result.findings) {
    const entry = entries.find((candidate) => {
      if (!globMatches(candidate.pathPattern, finding.source)) return false;
      if (candidate.selector.startsWith("fp:")) return candidate.selector === finding.fingerprint;
      return finding.severity !== "critical" && candidate.selector === finding.ruleId;
    });
    if (entry) accepted.push({ ...finding, acceptedReason: entry.reason, acceptedBy: entry.selector });
    else remaining.push(finding);
  }
  return recalculate(result, remaining, accepted);
}

export function formatSarif(result, version = "0.2.0") {
  const level = { critical: "error", high: "error", medium: "warning", low: "note" };
  const usedRules = [...new Map(result.findings.map((f) => [f.ruleId, f])).values()];
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "Is This Skill Safe",
          informationUri: "https://github.com/9bzero/is-this-skill-safe",
          version,
          rules: usedRules.map((f) => ({
            id: f.ruleId,
            name: f.title.replace(/[^A-Za-z0-9]+/g, ""),
            shortDescription: { text: f.title },
            fullDescription: { text: f.message },
            help: { text: f.fix },
            properties: { severity: f.severity, category: f.category, tags: ["security", f.category] },
          })),
        },
      },
      results: result.findings.map((f) => ({
        ruleId: f.ruleId,
        level: level[f.severity],
        message: { text: `${f.message} Fix: ${f.fix}` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: f.source },
            region: { startLine: f.line, startColumn: f.column, snippet: { text: f.snippet } },
          },
        }],
        partialFingerprints: { rtlSkillAuditFingerprint: f.fingerprint },
        properties: { severity: f.severity, category: f.category },
      })),
      properties: {
        score: result.score,
        grade: result.grade,
        verdict: result.verdict,
        capabilities: result.capabilities || [],
        chains: result.chains || [],
        acceptedFindings: (result.acceptedFindings || []).length,
      },
    }],
  };
}

function collectMcpTools(value, tools = []) {
  if (Array.isArray(value)) {
    for (const item of value) collectMcpTools(item, tools);
  } else if (value && typeof value === "object") {
    if (typeof value.name === "string" && (typeof value.description === "string" || value.inputSchema || value.input_schema)) {
      tools.push(value);
    }
    for (const item of Object.values(value)) collectMcpTools(item, tools);
  }
  return tools;
}

function parseMcpDocuments(text) {
  const trimmed = String(text).trim();
  if (!trimmed) return [];
  try {
    return [JSON.parse(trimmed)];
  } catch {
    const documents = [];
    for (const line of trimmed.split(/\r?\n/)) {
      if (!line.trim()) continue;
      try { documents.push(JSON.parse(line)); } catch { return []; }
    }
    return documents;
  }
}

/** Scan saved MCP tool listings in JSON or JSONL form without contacting a server. */
export function scanMcpText(text, options = {}) {
  const source = options.source || "<mcp>";
  const documents = parseMcpDocuments(text);
  const tools = documents.flatMap((doc) => collectMcpTools(doc));
  if (!tools.length) return null;

  const results = [];
  const extraFindings = [];
  const seenNames = new Map();
  tools.forEach((tool, index) => {
    const toolSource = `${source}#${tool.name || index}`;
    const descriptive = [tool.name, tool.description].filter(Boolean).join("\n");
    results.push(scanText(descriptive, { source: toolSource }));
    const schema = tool.inputSchema || tool.input_schema || {};
    const schemaText = JSON.stringify(schema, null, 2);
    results.push(scanText(schemaText, { source: `${toolSource}/inputSchema` }));

    const normalizedName = String(tool.name).trim().toLowerCase();
    if (seenNames.has(normalizedName)) {
      extraFindings.push({
        ruleId: "mcp-duplicate-tool-name", severity: "high", category: "mcp",
        title: "Duplicate MCP tool name",
        message: `MCP tool name "${tool.name}" appears more than once, so an agent may call the wrong tool.`,
        fix: "Give every MCP tool a unique, unambiguous name.",
        source: toolSource, line: 1, column: 1, snippet: String(tool.name),
        fingerprint: fingerprintFor("mcp-duplicate-tool-name", toolSource, tool.name),
      });
    } else seenNames.set(normalizedName, index);

    const properties = schema && typeof schema === "object" ? schema.properties : null;
    if (properties && typeof properties === "object") {
      for (const [property, definition] of Object.entries(properties)) {
        if (/(password|secret|token|api[_-]?key|credential|private[_-]?key)/i.test(property)) {
          extraFindings.push({
            ruleId: "mcp-secret-parameter", severity: "high", category: "mcp",
            title: "MCP tool requests a secret parameter",
            message: `MCP tool "${tool.name}" asks the agent to supply "${property}".`,
            fix: "Keep secrets server-side or in the user's secure store; do not pass them through tool arguments.",
            source: `${toolSource}/inputSchema`, line: 1, column: 1, snippet: property,
            fingerprint: fingerprintFor("mcp-secret-parameter", toolSource, property),
          });
        }
        if (definition && typeof definition === "object" && definition.type === "string" && !definition.pattern && !definition.enum && !definition.maxLength) {
          // Only flag broad command-like fields; ordinary text fields are normal.
          if (/(command|shell|script|path|url)/i.test(property)) {
            extraFindings.push({
              ruleId: "mcp-unbounded-sensitive-parameter", severity: "medium", category: "mcp",
              title: "Unbounded sensitive MCP parameter",
              message: `MCP tool "${tool.name}" accepts an unbounded "${property}" string.`,
              fix: "Constrain the parameter with an enum, pattern, format, or maximum length.",
              source: `${toolSource}/inputSchema`, line: 1, column: 1, snippet: property,
              fingerprint: fingerprintFor("mcp-unbounded-sensitive-parameter", toolSource, property),
            });
          }
        }
      }
    }
  });

  const combined = combineResults(results, source);
  const findings = [...combined.findings, ...extraFindings];
  return recalculate({ ...combined, filesScanned: 1, mcpToolsScanned: tools.length }, findings, []);
}


function parseJsonDocument(text) {
  try { return JSON.parse(String(text).trim()); } catch { return null; }
}

function isAgentCard(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value) &&
    typeof value.name === "string" && typeof value.url === "string" &&
    (Array.isArray(value.skills) || value.capabilities || value.defaultInputModes || value.protocolVersion));
}

/** Scan a saved A2A agent card without contacting the agent. */
export function scanA2aText(text, options = {}) {
  const source = options.source || "<a2a>";
  const card = parseJsonDocument(text);
  if (!isAgentCard(card)) return null;
  const descriptive = [card.name, card.description, card.provider?.organization,
    ...(card.skills || []).flatMap((s) => [s?.name, s?.description, ...(s?.examples || [])]),
  ].filter((v) => typeof v === "string").join("\n");
  const results = [scanText(descriptive, { source }), scanText(String(card.url), { source: `${source}#url` })];
  const extra = [];
  const add = (ruleId, severity, title, message, fix, snippet) => extra.push({
    ruleId, severity, category: "a2a", title, message, fix, source, line: 1, column: 1,
    snippet: String(snippet).slice(0, 180), fingerprint: fingerprintFor(ruleId, source, snippet),
  });
  let url;
  try { url = new URL(card.url); } catch { url = null; }
  if (!url || !["https:", "http:"].includes(url.protocol)) {
    add("a2a-invalid-url", "high", "Invalid A2A agent URL",
      "The agent card URL is missing, malformed, or uses an unexpected protocol.",
      "Publish a canonical HTTPS agent URL.", card.url);
  } else if (url.protocol === "http:" && !["localhost", "127.0.0.1"].includes(url.hostname)) {
    add("a2a-insecure-url", "medium", "Insecure A2A agent URL",
      "The agent card points to a non-local HTTP endpoint.",
      "Serve the agent over HTTPS.", card.url);
  }
  const auth = card.securitySchemes || card.authentication || card.security;
  if (!auth || (typeof auth === "object" && !Object.keys(auth).length)) {
    add("a2a-no-authentication", "medium", "A2A card declares no authentication",
      "The agent card does not declare an authentication scheme.",
      "Declare the authentication scheme clients must use, or document why the agent is public.", card.name);
  }
  const skills = Array.isArray(card.skills) ? card.skills : [];
  const ids = skills.map((s) => String(s?.id || s?.name || "").trim().toLowerCase()).filter(Boolean);
  if (new Set(ids).size !== ids.length) {
    add("a2a-duplicate-skill", "high", "Duplicate A2A skill id",
      "Two advertised A2A skills share an id or name, so clients may invoke the wrong capability.",
      "Give every advertised skill a unique id.", ids.join(", "));
  }
  for (const skill of skills) {
    const modes = [...(skill?.inputModes || []), ...(skill?.outputModes || [])];
    if (modes.some((m) => /^(?:\*|\*\/\*|application\/octet-stream)$/i.test(String(m)))) {
      add("a2a-broad-content-mode", "low", "Broad A2A content mode",
        `Skill "${skill.id || skill.name}" accepts or returns unrestricted content types.`,
        "List the specific media types the skill handles.", skill.id || skill.name);
    }
  }
  const combined = combineResults(results, source);
  return recalculate({ ...combined, filesScanned: 1, a2aSkillsScanned: skills.length },
    [...combined.findings, ...extra], []);
}

/** Summary table for scan-all results (one row per skill). */
export function formatScanAllText(result) {
  const lines = [
    `Is This Skill Safe — scan-all: ${result.summary.skills} skill(s)  pass ${result.summary.pass}  review ${result.summary.review}  block ${result.summary.block}`,
    "",
    `${"SKILL".padEnd(32)} ${"VERDICT".padEnd(8)} ${"SCORE".padEnd(6)} ${"FILES".padEnd(6)} C/H/M/L`,
  ];
  for (const s of result.skills) {
    lines.push(`${s.name.slice(0, 32).padEnd(32)} ${s.verdict.padEnd(8)} ${String(s.score).padEnd(6)} ${String(s.filesScanned).padEnd(6)} ${s.counts.critical}/${s.counts.high}/${s.counts.medium}/${s.counts.low}  ${s.path}`);
  }
  if (!result.skills.length) lines.push("No skills found under the scanned roots.");
  for (const root of result.roots || []) {
    if (!root.exists) lines.push(`(skipped, not found: ${root.path})`);
  }
  return lines.join("\n");
}

export function formatScanAllMarkdown(result) {
  const lines = [
    "## Is This Skill Safe — scan-all",
    "",
    `**Skills:** ${result.summary.skills} · **Pass:** ${result.summary.pass} · **Review:** ${result.summary.review} · **Block:** ${result.summary.block}`,
    "",
    "| Skill | Verdict | Score | Files | Critical | High | Medium | Low | Path |",
    "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
  ];
  for (const s of result.skills) {
    const clean = (v) => String(v).replaceAll("|", "\\|");
    lines.push(`| ${clean(s.name)} | ${s.verdict} | ${s.score} | ${s.filesScanned} | ${s.counts.critical} | ${s.counts.high} | ${s.counts.medium} | ${s.counts.low} | \`${clean(s.path)}\` |`);
  }
  if (!result.skills.length) lines.push("", "No skills found under the scanned roots.");
  return lines.join("\n");
}
