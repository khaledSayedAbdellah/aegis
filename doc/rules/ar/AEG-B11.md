# AEG-B11: إصدارات Android SDK قديمة في الـ APK

[English](../AEG-B11.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1, L2, R | [MASVS-CODE-1](https://mas.owasp.org/MASVS/controls/MASVS-CODE-1/) | [MASWE-0041](https://mas.owasp.org/MASWE/MASVS-CODE/MASWE-0041/), [MASWE-0042](https://mas.owasp.org/MASWE/MASVS-CODE/MASWE-0042/) | [CWE-1104](https://cwe.mitre.org/data/definitions/1104.html) |

## ليه دي مشكلة

الـ targetSdk القديم بيخلي سلوكيات قديمة وأقل أماناً شغالة، والـ minSdk الأقل من 24 بيسمح للتطبيق يشتغل على إصدارات Android ناقصها إصلاحات أمنية مهمة.

## aegis بيلاقيها إزاي

من الـ APK أو الـ AAB بعد البناء (`aegis --apk app.apk` أو `aegis run --mode apk`): aegis بيقرا اللي هيتنزل فعلاً، بعد ما Gradle وFlutter دمجوا كل حاجة.

نفس المشكلة في الكود، ومعاها مثال: [AEG-A10](AEG-A10.md).

## تصلحها إزاي

ارفع الـ targetSdk لآخر إصدار مطلوب في Google Play، والـ minSdk لـ 24 أو أكتر.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-B11
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-B11: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
