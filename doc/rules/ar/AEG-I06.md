# AEG-I06: ملف ممكن يحتوي أسرار متضمّن في الـIPA

[English](../AEG-I06.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-STORAGE-1](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/) | [MASWE-0004](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0004/) | - |

## ليه دي مشكلة

أي حد معاه الـIPA يقدر يقرا ملفات الموارد اللي جواه.

## aegis بيلاقيها إزاي

من الـ IPA بعد البناء (`aegis --ipa app.ipa` أو `aegis run --mode ipa`): aegis بيقرا الـ bundle والـ binaries زي ما هيتنزلوا.

نفس المشكلة في الكود، ومعاها مثال: [AEG-D09](AEG-D09.md).

## تصلحها إزاي

شيل المفاتيح الخاصة وملفات الإعدادات السرية من موارد التطبيق.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-I06
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-I06: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
