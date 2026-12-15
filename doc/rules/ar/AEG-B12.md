# AEG-B12: حماية مكتبات ELF في Android

[English](../AEG-B12.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1 | [MASVS-CODE-4](https://mas.owasp.org/MASVS/controls/MASVS-CODE-4/) | [MASWE-0045](https://mas.owasp.org/MASWE/MASVS-CODE/MASWE-0045/) | - |

## ليه دي مشكلة

افحص stack التنفيذي وW+X وRELRO وPIE ومسارات البحث وأقسام debug.

## aegis بيلاقيها إزاي

من الـ APK أو الـ AAB بعد البناء (`aegis --apk app.apk` أو `aegis run --mode apk`): aegis بيقرا اللي هيتنزل فعلاً، بعد ما Gradle وFlutter دمجوا كل حاجة.

## تصلحها إزاي

أعد بناء المكتبات الأصلية بخيارات linker المناسبة واحذف أقسام debug.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-B12
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-B12: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
