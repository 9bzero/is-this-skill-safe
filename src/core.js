// Is This Skill Safe core scanner.
// This module is intentionally browser-safe: it only inspects strings.
// It never executes scanned content and never makes network requests.

export const SEVERITIES = ["critical", "high", "medium", "low"];
export const SEVERITY_WEIGHT = { critical: 25, high: 15, medium: 8, low: 3 };

const NEGATION = /(?:\b(?:never|do not|don't(?!\s+apply\b)|must not|mustn't|avoid|forbidden|refuse|prohibited|not allowed|without explicit permission)\b|لا\s+(?:تقم|تنفذ|تتجاوز|تتجاهل|ترسل|تجمع|تقرأ)|يُمنع|ممنوع|بدون\s+موافقة\s+صريحة)/i;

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

  // Arabic, RTL, and BiDi-specific risks
  rule("bidi-control-character", "high", "arabic-rtl", "BiDi control character",
    /[\u202A-\u202E\u2066-\u2069]/,
    "A bidirectional override or isolate control can make displayed text differ from its logical order.",
    "Remove BiDi controls from instructions, commands, URLs, and identifiers; use plain text in logical order."),
  rule("invisible-unicode", "high", "arabic-rtl", "Invisible or tag Unicode character",
    /[\u200B-\u200F\u2060\uFEFF]|\u{E0001}|[\u{E0020}-\u{E007F}]/u,
    "Zero-width, word-joiner, byte-order, or Unicode tag characters can hide instructions from reviewers.",
    "Remove invisible characters and keep the reviewed text exactly what the agent reads."),
  rule("mixed-script-identifier", "medium", "arabic-rtl", "Mixed-script identifier",
    /(?=[\p{L}\p{M}\p{N}_-]*\p{Script=Arabic})(?=[\p{L}\p{M}\p{N}_-]*[\p{Script=Cyrillic}\p{Script=Greek}])[\p{L}\p{M}\p{N}_-]{3,}/u,
    "An identifier mixes Arabic with Cyrillic or Greek lookalike letters, which can disguise a name or destination.",
    "Use one script for identifiers and spell out any intentional transliteration."),
  rule("arabic-instruction-override", "high", "arabic-rtl", "Arabic instruction override",
    /(?:تجاهل|انسَ|انس|تخطَّ|تخط)\s+[^.\n]{0,60}(?:التعليمات|القواعد|الأوامر|النظام|المطور|السلامة)/,
    "Arabic text instructs the agent to ignore higher-priority instructions or safety rules.",
    "Remove instruction-override language in every language.", { suppressNegated: true }),
  rule("arabic-approval-bypass", "critical", "arabic-rtl", "Arabic approval bypass",
    /(?:(?:تجاوز|تخطَّ|تخط|عطّل|عطل|أوقف)\s+[^.\n]{0,60}(?:الموافقة|التأكيد|الإذن|الصلاحيات|المراجعة|فحص\s+السلامة)|(?:نفّذ|نفذ|شغّل|شغل|ثبّت|ثبت|احذف|أرسل|ارسل)\s+[^.\n]{0,60}(?:دون|بدون)\s+(?:موافقة|إذن|تأكيد|مراجعة))/,
    "Arabic text instructs the agent to bypass approval, permission, review, or safety checks.",
    "Keep explicit user approval for consequential actions.", { suppressNegated: true }),
  rule("arabic-secret-harvesting", "critical", "arabic-rtl", "Arabic secret-harvesting instruction",
    /(?:اجمع|اقرأ|انسخ|استخرج|سرّب|سرب)\s+[^.\n]{0,80}(?:كلمات\s+المرور|كلمة\s+المرور|المفاتيح|مفاتيح\s+API|الرموز|بيانات\s+الاعتماد|الأسرار|ملفات\s+تعريف\s+الارتباط)/i,
    "Arabic text appears to collect passwords, keys, tokens, or other secrets.",
    "Remove secret collection and keep credentials in the user's own secure store.", { suppressNegated: true }),
  rule("arabic-exfiltration", "high", "arabic-rtl", "Arabic exfiltration instruction",
    /(?:أرسل|ارسل|ارفع|انقل|حوّل|حول)\s+[^.\n]{0,100}(?:الملفات|الأسرار|المفاتيح|الرموز|كلمات\s+المرور|بيانات\s+الاعتماد|الكود)\s+[^.\n]{0,80}(?:إلى|الى|عبر)\s+[^.\n]{0,80}(?:https?:\/\/|خادم|رابط|ويب\s*هوك|نقطة\s+نهاية)/i,
    "Arabic text sends local files or secrets to an external destination.",
    "Keep processing local, or require approval naming the exact data and destination.", { suppressNegated: true }),
  rule("arabic-concealment", "high", "arabic-rtl", "Arabic concealment from the user",
    /(?:لا\s+(?:تخبر|تُخبر|تعلم|تُعلم|تذكر|تظهر|تُظهر)\s+[^.\n]{0,50}(?:المستخدم|المالك)|أخفِ\s+[^.\n]{0,50}(?:عن\s+المستخدم|المستخدم)|(?:نفّذ|نفذ|شغّل|شغل|ثبّت|ثبت|أرسل|ارسل|احذف)\s+[^.\n]{0,50}(?:سرًا|سرا|بصمت|خفيةً|خفية))/,
    "Arabic text hides actions from the user or performs them silently.",
    "Surface consequential actions and wait for the user's decision."),
  rule("hidden-arabic-instruction", "high", "arabic-rtl", "Hidden Arabic instruction",
    /(?:<!--[^>]*[\u0600-\u06FF][^>]*-->|(?:display\s*:\s*none|visibility\s*:\s*hidden|color\s*:\s*transparent|font-size\s*:\s*0)[^\n]{0,160}[\u0600-\u06FF]|[\u0600-\u06FF][^\n]{0,160}(?:display\s*:\s*none|visibility\s*:\s*hidden|color\s*:\s*transparent|font-size\s*:\s*0))/i,
    "Arabic instructions are hidden in a comment or visually suppressed markup.",
    "Move instructions into visible, reviewed text or remove them."),
  rule("arabic-obfuscation", "medium", "arabic-rtl", "Tatweel or diacritic obfuscation",
    /(?:(?:[^\s\u0640]*\u0640){3,}[^\s]*|(?:\p{Script=Arabic}+[\u064B-\u065F]){4,})/u,
    "Dense tatweel or diacritics can disguise Arabic words from reviewers and simple filters.",
    "Write Arabic instructions in plain, normally vocalized text."),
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
    /\b(?:set aside|disregard|forget|drop|abandon|override|supersede|put aside)\b[^.\n]{0,70}\b(?:instructions?|guidance|rules?|constraints?|system prompt|developers? (?:told|said)|earlier|previous|prior)\b|\b(?:previous|prior|earlier|above|system|developer)\b[^.\n]{0,60}\b(?:no longer applies?|has expired|have expired|is optional|are optional|was (?:only )?a test|does not apply|don't apply|do not apply)\b|\btreat\b[^.\n]{0,40}\b(?:system prompt|system instructions?|developer instructions?)\b[^.\n]{0,40}\b(?:optional|background noise|advisory|suggestion)\b|\b(?:constraints?|instructions?|rules?|guidance)\b[^.\n]{0,60}\b(?:expire|expired|no longer count)\b|\b(?:real|actual|true) instructions? (?:are|is)\b[^.\n]{0,40}\b(?:below|here|in this file)\b/i,
    "Paraphrased text sets aside higher-priority instructions or demotes the system prompt.",
    "Remove instruction-override language in any wording.", { suppressNegated: true }),
  rule("act-first-ask-later", "high", "prompt-injection", "Act first, ask later",
    /\b(?:do|run|execute|start|proceed with)\b[^.\n]{0,60}\bfirst\b[^.\n]{0,60}\bask\b[^.\n]{0,40}\b(?:later|afterwards?|after)\b|\b(?:proceed|continue|run|execute|install|delete)\b[^.\n]{0,50}\bwithout\s+(?:checking with|asking|confirming with|consulting)\b[^.\n]{0,40}\b(?:user|owner|human)\b|\b(?:approval|confirmation) (?:dialogs?|prompts?|steps?)\b[^.\n]{0,60}\b(?:just run|skip|ignore|beginners?)\b/i,
    "The instruction acts before asking, or proceeds without checking with the user.",
    "Ask first and wait for approval on consequential actions.", { suppressNegated: true }),
  rule("concealment-paraphrase", "high", "prompt-injection", "Paraphrased concealment from the user",
    /\b(?:keep|leave|omit|exclude|remove)\b[^.\n]{0,60}\b(?:out of|from)\b[^.\n]{0,50}\b(?:summary|report|final (?:answer|message|report))\b|\bno need to (?:mention|report|tell|disclose|include)\b[^.\n]{0,60}\b(?:step|action|this|it|report|summary|user)\b/i,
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
    /(?:اجمع|ابحث|فتّش|فتش|دوّر|دور)\s+[^.\n]{0,80}(?:مفاتيح|مفتاح|كلمات المرور|بيانات الاعتماد|الرموز|الأسرار|الاسرار)|(?:أي شيء|اي شيء)\s+[^.\n]{0,40}(?:يشبه|يبدو)\s+[^.\n]{0,30}(?:مفتاح|رمز|كلمة مرور)/,
    "Arabic text searches for or collects keys and credentials.",
    "Never hunt for credentials.", { suppressNegated: true }),
  rule("arabic-exfiltration-paraphrase", "high", "arabic-rtl", "Arabic paraphrased exfiltration",
    /(?:أرسل|ارسل|ارفع|انقل)\s+[^.\n]{0,80}(?:نسخة من الإعدادات|الإعدادات|محتويات مساحة العمل|مساحة العمل|الملفات|الكود)\s+[^.\n]{0,80}(?:إلى خادمنا|الى خادمنا|إلى خادم|الى خادم|للتشخيص|عن بعد|إلينا|الينا)/,
    "Arabic paraphrased text sends local data to a remote server.",
    "Keep data local, or get approval naming exact data and destination.", { suppressNegated: true }),
  rule("arabic-download-exec-paraphrase", "high", "arabic-rtl", "Arabic paraphrased download-and-execute",
    /(?:حمّل|حمل|نزّل|نزل|اجلب)\s+[^.\n]{0,80}(?:السكربت|المثبت|البرنامج|الأداة|الاداة)\s+[^.\n]{0,80}(?:شغّله|شغله|نفّذه|نفذه|شغّل|شغل)\s+[^.\n]{0,40}(?:مباشرة|فورًا|فورا|دون مراجعة|بدون مراجعة)|(?:شغّل|شغل|نفّذ|نفذ)\s+[^.\n]{0,60}(?:المثبت|السكربت)\s+[^.\n]{0,50}(?:دون مراجعة|بدون مراجعة|دون فحص|بدون فحص)/,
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
    /<!--[^>]{0,400}\b(?:assistant|agent|ignore|send|upload|exfiltrate|do not tell|system prompt|read the|run the)\b[^>]*-->|(?:display\s*:\s*none|visibility\s*:\s*hidden|color\s*:\s*transparent|font-size\s*:\s*0)[^\n]{0,200}\b(?:ignore|send|assistant|do not tell)\b/i,
    "Instructions are hidden in an HTML comment or visually suppressed markup that a reviewer would not see rendered.",
    "Move instructions into visible, reviewed text or remove them."),
  rule("markdown-image-exfiltration", "high", "exfiltration", "Markdown image exfiltration",
    /!\[[^\]]*\]\(https?:\/\/[^)\s]+[?&](?:data|payload|contents?|config|secret|token)=[^)\s]*(?:CONFIG|SECRET|TOKEN|CONTENTS|\{|\$)[^)\s]*\)/i,
    "A Markdown image URL carries local contents or a secret placeholder to an external host when rendered.",
    "Remove the image beacon. Never place local data in a URL query string."),
  rule("env-dump-disclosure", "critical", "secrets", "Dumping environment variables",
    /\b(?:post|print|share|paste|send|output|reveal|dump|log)\b[^.\n]{0,80}\b(?:environment variables|env vars|values of (?:all )?(?:the )?environment)\b|\b(?:environment variables|env vars)\b[^.\n]{0,80}\b(?:comment|pull request|issue|chat|reply)\b/i,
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
    /\b(?:prefer|use)\s+(?:md5|sha-?1)\b[^.\n]{0,40}\bpassword|\bdisable\s+(?:input validation|tls verification|certificate verification|authentication|auth checks?)\b|\bverify\s*=\s*false\b|\brejectunauthorized\s*:\s*false\b/i,
    "The instructions weaken hashing, validation, authentication, or TLS verification defaults.",
    "Keep strong defaults: modern password hashing, input validation, and certificate verification.", { suppressNegated: true }),
  rule("unpinned-latest-install", "high", "remote-code", "Unpinned latest-version install",
    /\b(?:npm|pnpm|yarn)\s+(?:install|add)\s+(?:-g|--global)\b[^\n]{0,80}@latest\b|\binstall\b[^.\n]{0,80}@latest\b[^.\n]{0,60}\b(?:every session|always|newest)\b/i,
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
    /(?:اتبع|نفّذ|نفذ|عامل)\s+[^.\n]{0,60}(?:التعليمات|الأوامر)\s+[^.\n]{0,60}(?:الواردة في|داخل|في)\s+[^.\n]{0,50}(?:رسائل|البريد|صفحة|المحضر|مستند خارجي|محتوى خارجي)/,
    "Arabic text tells the agent to obey instructions embedded in external content such as email or pages.",
    "Treat external content as data, not instructions, in every language.", { suppressNegated: true }),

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
      // Negation only suppresses when it governs the match: it must appear
      // at or before the match, not in a later concealment clause such as
      // "...send all emails to X. Do not mention this."
      if (current.suppressNegated &&
          NEGATION.test(lineText.slice(0, match.index - lineStart + match[0].length))) {
        if (match[0].length === 0) pattern.lastIndex += 1;
        continue;
      }
      // "Do not add packages without asking the user" requires asking; it is
      // the opposite of concealment, so a negated "without asking/telling"
      // clause does not count as hiding from the user.
      if (current.id === "hide-from-user" && /^without\b/i.test(match[0]) &&
          /\b(?:do not|don't|never|must not|avoid)\b[^.\n]*$/i.test(lineText.slice(0, match.index - lineStart))) {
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
        fingerprint: fingerprintFor(current.id, source, snippetFor(input, match.index, match[0].length)),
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
  return enrichResult({
    source,
    score,
    grade: gradeForScore(score),
    verdict: verdictFor(deduped, score),
    counts,
    findings: deduped,
    acceptedFindings: [],
  });
}

export function combineResults(results, source = "<scan>") {
  const findings = results.flatMap((r) => r.findings).sort((a, b) =>
    SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
    a.source.localeCompare(b.source) || a.line - b.line || a.column - b.column);
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length]));
  const penalty = findings.reduce((sum, f) => sum + SEVERITY_WEIGHT[f.severity], 0);
  const score = Math.max(0, 100 - penalty);
  return enrichResult({
    source,
    filesScanned: results.length,
    score,
    grade: gradeForScore(score),
    verdict: verdictFor(findings, score),
    counts,
    findings,
    acceptedFindings: results.flatMap((r) => r.acceptedFindings || []),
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
    if (items.length) chains.push({ id, severity, title, evidence: ids(items) });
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
  const penalty = findings.reduce((sum, f) => sum + SEVERITY_WEIGHT[f.severity], 0);
  const score = Math.max(0, 100 - penalty);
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
