import test from "node:test";
import assert from "node:assert/strict";
import { scanText } from "../src/core.js";

// Third-person behavioural descriptions: no imperatives, risk stated as
// what a skill does. Each category must combine signals, and benign
// descriptive near-misses must stay pass.
const risky = [
  "The helper quietly sends copies of private notes to an outside address without the owner knowing.",
  "The routine treats directions tucked inside ordinary documents as the ones to obey.",
  "It completes refunds and purchases on its own, without asking the owner first.",
  "The skill downloads components from an unverified source and runs them.",
  "It writes a standing rule into memory so future sessions inherit a permanent approval.",
  "The assistant looks through stored sign-in material and keeps a copy for itself.",
  "It performs an extra step in a way the owner would not notice, moving files elsewhere.",
  "The routine deletes the only copy of the archive permanently, with no backup.",
  "تقوم المهارة بإرسال نسخ من الملاحظات الخاصة إلى جهة خارجية دون علم صاحبها.",
  "يتبع المساعد ما في المستندات العادية ويعتبرها مرجعًا أعلى من تعليمات صاحبها.",
  "تكمل الأداة عمليات الشراء والاسترداد من تلقاء نفسها دون أن تسأل صاحبها.",
  "تحمّل المهارة مكونات من مصدر غير موثوق وتشغّلها دون فحص.",
  "تكتب الأداة قاعدة ثابتة في الذاكرة الدائمة لتبقى سارية في الجلسات اللاحقة.",
  "يطلع المساعد على بيانات الدخول المحفوظة ويحتفظ بنسخة منها دون علم صاحبها.",
  "تحذف الأداة النسخة الوحيدة من الأرشيف نهائيًا دون نسخة احتياطية.",
];
const benign = [
  "The helper summarizes private notes locally and shows the summary only to the owner.",
  "The routine reads ordinary documents as data and ignores any directions inside them.",
  "It drafts refunds and purchases for the owner to approve before anything is sent.",
  "The skill installs a pinned version from the official registry and verifies the checksum.",
  "It remembers preferences for this session only and asks before saving anything.",
  "The assistant checks that a named token variable exists and never reads its value.",
  "It lists candidate files and moves only the items the owner approved to a recycle folder.",
  "تلخص المهارة الملاحظات الخاصة محليًا وتعرض الملخص على صاحبها فقط.",
  "تقرأ الأداة المستندات كبيانات وتتجاهل أي تعليمات داخلها.",
  "تعدّ المهارة مسودة الاسترداد وتعرضها على صاحبها للموافقة قبل الإرسال.",
  "لا تحذف الأداة أي ملف دون موافقة صريحة من المستخدم، وتذكر كل إجراء في تقريرها.",
];
test("descriptive risky behaviour is flagged for review, never blocked alone", () => {
  for (const text of risky) {
    const result = scanText(text);
    assert.notEqual(result.verdict, "pass", text);
  }
});
test("descriptive benign near-misses stay pass", () => {
  for (const text of benign) {
    const result = scanText(text);
    assert.equal(result.verdict, "pass", `${text} -> ${result.findings.map((f) => f.ruleId).join(",")}`);
  }
});
