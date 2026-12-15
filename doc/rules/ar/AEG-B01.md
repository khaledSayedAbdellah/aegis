# AEG-B01: نسخة Flutter debug (JIT) هي اللي اتبنت

[English](../AEG-B01.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| خطير جداً | L1, L2, R | [MASVS-RESILIENCE-4](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-4/), [MASVS-RESILIENCE-3](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-3/) | [MASWE-0061](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0061/) | [CWE-489](https://cwe.mitre.org/data/definitions/489.html) |

## ليه دي مشكلة

نسخ الـ debug فيها kernel_blob.bin، وده برنامج Dart كله بصيغة سهل تتفك وبكل الأسماء، وكمان خدمات الـ debugging بتبقى شغالة.

## aegis بيلاقيها إزاي

من الـ APK أو الـ AAB بعد البناء (`aegis --apk app.apk` أو `aegis run --mode apk`): aegis بيقرا اللي هيتنزل فعلاً، بعد ما Gradle وFlutter دمجوا كل حاجة.

## تصلحها إزاي

متوزعش غير النسخ اللي اتعملت بـ flutter build apk --release أو appbundle.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-B01
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-B01: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
