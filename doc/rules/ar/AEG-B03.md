# AEG-B03: الـ manifest النهائي بيضعّف الـ backup أو أمان الشبكة

[English](../AEG-B03.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-NETWORK-1](https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/), [MASVS-STORAGE-2](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-2/) | [MASWE-0026](https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0026/), [MASWE-0006](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0006/) | [CWE-319](https://cwe.mitre.org/data/definitions/319.html) |

## ليه دي مشكلة

المكتبات ممكن تضيف attributes زي usesCleartextTraffic أو allowBackup للـ manifest، وممكن network security config من مكتبة يخفف قواعد الـ TLS. واللي بيتشحن هو النتيجة النهائية بعد الدمج.

## aegis بيلاقيها إزاي

من الـ APK أو الـ AAB بعد البناء (`aegis --apk app.apk` أو `aegis run --mode apk`): aegis بيقرا اللي هيتنزل فعلاً، بعد ما Gradle وFlutter دمجوا كل حاجة.

نفس المشكلة في الكود، ومعاها مثال: [AEG-A03](AEG-A03.md).

## تصلحها إزاي

اعمل override للقيمة في الـ manifest بتاعك بـ tools:replace (مثلاً tools:replace="android:usesCleartextTraffic") وحط القيمة الآمنة.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-B03
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-B03: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
