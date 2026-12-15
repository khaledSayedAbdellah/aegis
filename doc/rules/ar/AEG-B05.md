# AEG-B05: صلاحيات حساسة ضافتها مكتبات

[English](../AEG-B05.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| منخفض (متوسط في L2) | L1, L2, R | [MASVS-PRIVACY-1](https://mas.owasp.org/MASVS/controls/MASVS-PRIVACY-1/) | [MASWE-0066](https://mas.owasp.org/MASWE/MASVS-PRIVACY/MASWE-0066/) | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) |

## ليه دي مشكلة

الـ plugins ممكن تضيف صلاحيات انت مطلبتهاش. كل صلاحية حساسة بتوسّع اللي المهاجم ياخده لو التطبيق اتخترق، وكمان Google Play ممكن يرفض أو يقيّد التطبيق لو طالبها من غير سبب.

## aegis بيلاقيها إزاي

من الـ APK أو الـ AAB بعد البناء (`aegis --apk app.apk` أو `aegis run --mode apk`): aegis بيقرا اللي هيتنزل فعلاً، بعد ما Gradle وFlutter دمجوا كل حاجة.

## تصلحها إزاي

شيل الصلاحيات اللي مش محتاجها من الـ manifest بتاعك بـ &lt;uses-permission android:name="..." tools:node="remove"/>.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-B05
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-B05: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
