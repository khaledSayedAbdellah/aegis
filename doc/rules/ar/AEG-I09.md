# AEG-I09: بيانات تصحيح المصدر لسه موجودة في ملف iOS التنفيذي

[English](../AEG-I09.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| منخفض | R | [MASVS-RESILIENCE-3](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-3/) | [MASWE-0061](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0061/) | - |

## ليه دي مشكلة

مدخلات N_STAB ممكن تكشف تفاصيل المصدر. الرموز المصدّرة العادية ما بتتحسبش بيانات تصحيح.

## aegis بيلاقيها إزاي

من الـ IPA بعد البناء (`aegis --ipa app.ipa` أو `aegis run --mode ipa`): aegis بيقرا الـ bundle والـ binaries زي ما هيتنزلوا.

## تصلحها إزاي

احذف بيانات تصحيح المصدر من الملفات اللي بتتوزع، واحتفظ بملفات dSYM منفصلة لتحليل الأعطال.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-I09
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-I09: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
