# AEG-B07: كود Dart اللي اتشحن مش متعمله obfuscation

[English](../AEG-B07.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| منخفض (متوسط في L2) | L1, L2, R | [MASVS-RESILIENCE-3](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-3/) | [MASWE-0059](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0059/) | [CWE-656](https://cwe.mitre.org/data/definitions/656.html) |

## ليه دي مشكلة

وجود أسماء كلاسات مقروءة في libapp.so معناه إن الـ release اتبنى من غير --obfuscate، فأدوات زي blutter بتطلع خريطة مقروءة للكود بتاعك، ومنها فحوصات الأمان.

## aegis بيلاقيها إزاي

من الـ APK أو الـ AAB بعد البناء (`aegis --apk app.apk` أو `aegis run --mode apk`): aegis بيقرا اللي هيتنزل فعلاً، بعد ما Gradle وFlutter دمجوا كل حاجة.

نفس المشكلة في الكود، ومعاها مثال: [AEG-P10](AEG-P10.md).

## تصلحها إزاي

اعمل البيلد بـ flutter build apk --release --obfuscate --split-debug-info=build/symbols، واحتفظ بالـ symbols عشان تقرا تقارير الـ crash.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-B07
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-B07: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
