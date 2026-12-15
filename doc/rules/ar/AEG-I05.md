# AEG-I05: التحقق من توقيع الـIPA فشل

[English](../AEG-I05.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-RESILIENCE-2](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-2/) | - | - |

## ليه دي مشكلة

تطبيق الـrelease والكود المتضمّن فيه لازم يكون ليهم توقيع Apple صالح.

## aegis بيلاقيها إزاي

من الـ IPA بعد البناء (`aegis --ipa app.ipa` أو `aegis run --mode ipa`): aegis بيقرا الـ bundle والـ binaries زي ما هيتنزلوا.

## تصلحها إزاي

صدّر نسخة الـrelease من Xcode بتوقيع صالح لطريقة التوزيع.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-I05
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-I05: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
