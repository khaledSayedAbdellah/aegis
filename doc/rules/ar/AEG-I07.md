# AEG-I07: الملف التنفيذي على iOS من غير علم PIE في الرأس

[English](../AEG-I07.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1 | [MASVS-CODE-4](https://mas.owasp.org/MASVS/controls/MASVS-CODE-4/) | [MASWE-0045](https://mas.owasp.org/MASWE/MASVS-CODE/MASWE-0045/) | - |

## ليه دي مشكلة

شرائح Mach-O التنفيذية المفروض تطلب التحميل بعناوين مستقلة. العلم ده ما بيتستخدمش للحكم على المكتبات المشتركة.

## aegis بيلاقيها إزاي

من الـ IPA بعد البناء (`aegis --ipa app.ipa` أو `aegis run --mode ipa`): aegis بيقرا الـ bundle والـ binaries زي ما هيتنزلوا.

## تصلحها إزاي

راجع إعدادات الربط لنسخة الإصدار وفعّل PIE للملفات التنفيذية، وبعدها افحص IPA المبني من جديد.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-I07
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-I07: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
