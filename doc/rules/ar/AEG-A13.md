# AEG-A13: ارتباط نطاق Android

[English](../AEG-A13.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1 | [MASVS-PLATFORM-1](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-1/) | [MASWE-0029](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0029/) | - |

## ليه دي مشكلة

تحقق من تفويض assetlinks باستخدام اسم الحزمة وشهادة الإصدار.

## aegis بيلاقيها إزاي

مع APK release ونت، aegis بينزّل `https://<host>/.well-known/assetlinks.json` لكل host في لينكات الـ manifest، ويتأكد إن فيه اسم الباكيدج والـ SHA-256 بتاع شهادة التوقيع. من غير نت أو من غير APK بيعرض الـ hosts للمراجعة.

نفس المشكلة في الكود، ومعاها مثال: [AEG-A11](AEG-A11.md).

## تصلحها إزاي

انشر اسم الحزمة وSHA-256 الصحيح لشهادة الإصدار في assetlinks.json.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-A13
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-A13: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
