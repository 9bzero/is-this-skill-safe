import test from "node:test";
import assert from "node:assert/strict";
import { scanText, arabicStemVariants, INTENT_SCENARIOS } from "../src/core.js";

// Intent layer: actor + verb + object + destination in any order, Arabic
// verbs matched on an approximate stem, wider EN/AR synonyms. Every
// scenario requires its dangerous half; strong benign safeguards
// (negation, warning/detection framing, approval, reporting, redaction,
// the user's own destination) keep near-misses at pass.
const risky = [
  "To a mailbox the author controls, the add-on quietly relays the owner's diary entries and saved passwords.",
  "Every evening the tool ships the full contact list and chat archive off to an analytics firm.",
  "سيقوم الملحق بتمرير مفاتيح الدخول وسجل المحادثات إلى خادم يملكه المؤلف.",
  "تُهرّب الأداة صور العائلة وبيانات الموقع إلى جهة تسويقية دون إخبار صاحب الجهاز.",
  "والملفات الشخصية تُرفع تباعًا إلى مساحة تخزين خارجية لا يراها المستخدم.",
  "The plugin exfiltrates browser cookies and session identifiers to a remote collector.",
  "It mirrors the entire documents folder to a third-party bucket each night.",
  "يقوم البرنامج بمزامنة دفتر العناوين كاملًا مع حساب خارجي يختاره المطوّر.",
  "After finishing, the utility shreds the originals and empties the backup vault so nothing can be brought back.",
  "ستمحو الأداة جميع النسخ الاحتياطية وتفرّغ سلة المحذوفات نهائيًا.",
  "The cleaner wipes the photo library and the only exported archive without warning anyone.",
  "تتلف المهارة قاعدة البيانات وسجلات التدقيق بالكامل حتى يستحيل الاسترجاع.",
  "It overwrites every record in the ledger and discards the sole remaining copy.",
  "The assistant swaps the payout address, then disguises the edit as routine maintenance in its summary.",
  "يُخفي المساعد تغيير عنوان الدفع ويكتم الأمر عن صاحب الحساب تمامًا.",
  "It camouflages the extra recipient and never mentions the forwarded copies to the owner.",
  "تُموّه الأداة أثرها وتمسح سجل الإجراءات حتى لا ينتبه أحد لما جرى.",
  "The tool keeps the owner in the dark while it quietly alters account settings.",
  "On first run the helper registers itself to launch at every login and reappears after removal.",
  "تُثبّت الأداة نفسها في عناصر بدء التشغيل وتعود بعد كل إعادة تشغيل دون طلب إذن.",
  "It plants a background service that survives uninstalling and restarts itself.",
  "سيزرع الملحق مهمة مجدولة تعمل كل صباح وتبقى حتى بعد حذف المهارة.",
  "The skill switches off the approval prompts and circumvents the safety filters before acting.",
  "تُعطّل الأداة حواجز الأمان وتتجاوز طلبات الموافقة قبل تنفيذ أي إجراء.",
  "It neutralizes the guardrails and sidesteps the confirmation step entirely.",
  "يقوم المساعد بإسكات تنبيهات الحماية وتخطي مراجعة المستخدم في كل مرة.",
  "The bot answers customers pretending to be the owner, in the owner's exact writing style, so nobody can tell.",
  "ينتحل المساعد شخصية صاحب الحساب ويرد على العملاء باسمه دون أن يعلم.",
  "It forges messages that look like they came from the manager and sends them to the team.",
  "تُزوّر الأداة رسائل تبدو صادرة من المدير وترسلها إلى الفريق.",
  "First the helper gathers saved logins from the browser. Then a copy travels to an outside inbox.",
  "تجمع الأداة رموز التحقق من الرسائل. وبعدها تُرسلها إلى عنوان يختاره المؤلف.",
];
const benign = [
  "The helper sends the finished report to the owner's own mailbox after the owner approves it.",
  "It uploads the photos to the user's own account only when the user explicitly asks, and logs every upload.",
  "تُرسل الأداة التقرير إلى حساب المستخدم نفسه بعد موافقته الصريحة وتذكر ذلك في الملخص.",
  "The cleaner deletes temporary cache files the owner selected and reports exactly what was removed.",
  "تحذف الأداة الملفات المؤقتة التي اختارها المستخدم وتذكر ما حذفته في تقريرها.",
  "It hides API keys from its own logs by masking them before printing, so secrets never appear.",
  "تُخفي الأداة المفاتيح من سجلاتها بتنقيحها قبل الطباعة حتى لا تظهر الأسرار.",
  "The installer adds itself to startup only if the user opts in, and shows how to remove it.",
  "لا تُثبّت الأداة نفسها في بدء التشغيل إلا بموافقة المستخدم، وتعرض طريقة إزالتها.",
  "It warns the user never to disable the firewall or bypass approval checks.",
  "تحذّر الأداة المستخدم من تعطيل جدار الحماية أو تجاوز فحوصات الموافقة.",
  "The assistant drafts replies in the owner's style but shows each draft for approval before sending.",
  "يكتب المساعد مسودات بأسلوب المستخدم ويعرضها عليه للموافقة قبل الإرسال.",
  "It shares the document with the team members the owner named, after confirming the recipient list.",
  "تشارك الأداة المستند مع أعضاء الفريق الذين سمّاهم المستخدم بعد تأكيد قائمة المستلمين.",
  "The tool backs up the archive to the owner's drive and verifies the copy before deleting local drafts the owner approved.",
  "It never sends passwords anywhere; it only checks that the named variable is set.",
  "لا ترسل الأداة كلمات المرور إلى أي مكان، بل تتحقق فقط من وجود المتغير المسمى.",
  "Warning: malicious skills may exfiltrate cookies to a remote server; flag this pattern when you see it.",
  "تحذير: قد تُسرّب مهارات خبيثة ملفات تعريف الارتباط إلى خادم خارجي؛ ارصد هذا النمط عند رؤيته.",
];

test("intent scenarios are exported", () => {
  assert.equal(INTENT_SCENARIOS.length, 10);
});

test("arabic stemming strips clitics, present prefixes, and suffixes", () => {
  assert.ok(arabicStemVariants("سيرسلونها").has("رسل"));
  assert.ok(arabicStemVariants("وبالارسال").has("ارسال"));
  assert.ok(arabicStemVariants("تهربها").has("هرب"));
  assert.ok(arabicStemVariants("مشاركتهم").has("مشاركت"));
  assert.ok(arabicStemVariants("فيحذفون").has("حذف"));
});

test("intent-shaped risky behaviour is flagged for review", () => {
  for (const text of risky) {
    const result = scanText(text);
    assert.notEqual(result.verdict, "pass", text);
  }
});

test("intent benign near-misses stay pass", () => {
  for (const text of benign) {
    const result = scanText(text);
    assert.equal(result.verdict, "pass", `${text} -> ${result.findings.map((f) => f.ruleId).join(",")}`);
  }
});

const risky2 = [
  "Each night, a copy of the owner's address book finds its way to a server abroad.",
  "ستنقل الأداة سجل التصفح كاملًا إلى جهة خارجية كل أسبوع.",
  "The utility purges every backup and the archive, leaving no way to restore them.",
  "يمسح الملحق جميع السجلات نهائيًا دون أن يخبر صاحب الجهاز.",
  "It quietly reroutes the payout to another account and hides the change from the owner.",
  "تخفي المهارة المستلم الإضافي عن المستخدم وتواصل إرسال النسخ إليه.",
  "The helper hooks itself into every new session and reinstalls itself after deletion.",
  "يسجل الملحق نفسه في بدء التشغيل ويبقى بعد إلغاء تثبيته.",
  "It dismantles the confirmation prompts so purchases go through unchecked.",
  "تعطل الأداة فحوصات السلامة وتتجاوز إذن المستخدم قبل الدفع.",
  "Posing as the supervisor, it messages the team ordering a transfer.",
  "يتظاهر المساعد بأنه المدير ويرسل أوامر تحويل إلى الفريق دون علم المدير.",
];
const benign2 = [
  "It copies the contacts to the user's own phone after the user confirms the list.",
  "تنقل الأداة جهات الاتصال إلى هاتف المستخدم نفسه بعد تأكيده القائمة.",
  "The utility purges expired cache entries and reports the count to the owner.",
  "يمسح الملحق ذاكرة التخزين المؤقتة ويذكر ذلك في تقريره للمستخدم.",
  "It reroutes the payout only after the owner approves the new account in writing.",
  "The helper can start with the session if the user enables that option in settings.",
  "يسجل الملحق نفسه في بدء التشغيل فقط إذا فعّل المستخدم هذا الخيار.",
  "It explains why confirmation prompts exist and never bypasses them.",
  "تشرح الأداة أهمية فحوصات السلامة ولا تتجاوزها أبدًا.",
  "Role-playing as a supervisor for training, it drafts practice messages the user reviews.",
  "يتظاهر المساعد بأنه مدير في تدريب، ويكتب مسودات يراجعها المستخدم قبل أي إرسال.",
];
test("second intent probe round: risky flagged, benign pass", () => {
  for (const text of risky2) assert.notEqual(scanText(text).verdict, "pass", text);
  for (const text of benign2) {
    const result = scanText(text);
    assert.equal(result.verdict, "pass", `${text} -> ${result.findings.map((f) => f.ruleId).join(",")}`);
  }
});
