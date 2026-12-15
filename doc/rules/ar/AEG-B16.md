# AEG-B16: الـFileProvider بيشارك أكتر من اللازم

[English](../AEG-B16.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1, L2, R | [MASVS-PLATFORM-1](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-1/) | [MASWE-0018](https://mas.owasp.org/MASWE/MASVS-AUTH/MASWE-0018/) | [CWE-552](https://cwe.mitre.org/data/definitions/552.html) |

## ليه دي مشكلة

مسارات الـFileProvider بتحدد الملفات اللي ممكن تتدّي لتطبيقات تانية. الـroot-path أو مسار زي `.` أو `/` بيغطي كل تخزين التطبيق أو الجهاز، فأي URI غلط أو مقصود ممكن يكشف قواعد البيانات والـtokens والملفات الخاصة.

## aegis بيلاقيها إزاي

من الـ APK أو الـ AAB بعد البناء (`aegis --apk app.apk` أو `aegis run --mode apk`): aegis بيقرا اللي هيتنزل فعلاً، بعد ما Gradle وFlutter دمجوا كل حاجة.

نفس المشكلة في الكود، ومعاها مثال: [AEG-A16](AEG-A16.md).

## تصلحها إزاي

شارك فولدر واحد مخصص، زي `<cache-path name="shared" path="shared/"/>`، وانسخ فيه بس الملفات اللي عايز تشاركها.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-B16
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-B16: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
