# AEG-B06: سر (secret) جوه الـ APK

[English](../AEG-B06.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-STORAGE-1](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/) | [MASWE-0004](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0004/) | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) |

## ليه دي مشكلة

القيم اللي بتتبعت بـ --dart-define أو --dart-define-from-file أو اللي بتعملها أدوات زي envied، بتتحط في libapp.so كـ strings عادية. مش بتظهر في السورس فأدوات فحص السورس مش بتشوفها، لكن أمر strings على الـ APK بيطلعها.

## aegis بيلاقيها إزاي

من الـ APK أو الـ AAB بعد البناء (`aegis --apk app.apk` أو `aegis run --mode apk`): aegis بيقرا اللي هيتنزل فعلاً، بعد ما Gradle وFlutter دمجوا كل حاجة.

نفس المشكلة في الكود، ومعاها مثال: [AEG-D01](AEG-D01.md).

## تصلحها إزاي

متحطش مفاتيح سرية في التطبيق خالص. خلي التطبيق ينادي الـ backend اللي معاه المفتاح، أو استخدم tokens قصيرة العمر لكل مستخدم.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-B06
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-B06: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
