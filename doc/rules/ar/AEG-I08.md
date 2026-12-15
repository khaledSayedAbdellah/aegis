# AEG-I08: ملف iOS بيطلب ذاكرة قابلة للكتابة والتنفيذ أو stack قابل للتنفيذ

[English](../AEG-I08.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1 | [MASVS-CODE-4](https://mas.owasp.org/MASVS/controls/MASVS-CODE-4/) | [MASWE-0045](https://mas.owasp.org/MASWE/MASVS-CODE/MASWE-0045/) | - |

## ليه دي مشكلة

بيفحص MH_ALLOW_STACK_EXECUTION والصلاحيات المبدئية للـsegments. التأكد من تطبيق السياسة على iOS محتاج اختبار وقت التشغيل.

## aegis بيلاقيها إزاي

من الـ IPA بعد البناء (`aegis --ipa app.ipa` أو `aegis run --mode ipa`): aegis بيقرا الـ bundle والـ binaries زي ما هيتنزلوا.

## تصلحها إزاي

شيل خيارات الربط اللي بتطلب stack قابل للتنفيذ وصلاحيات الكتابة والتنفيذ غير المقصودة من نسخة الإصدار.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-I08
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-I08: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
