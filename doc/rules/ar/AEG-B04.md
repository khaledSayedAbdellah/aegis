# AEG-B04: مكوّن exported من غير permission في الـmanifest النهائي

[English](../AEG-B04.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1, L2, R | [MASVS-PLATFORM-1](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-1/) | [MASWE-0018](https://mas.owasp.org/MASWE/MASVS-AUTH/MASWE-0018/) | [CWE-926](https://cwe.mitre.org/data/definitions/926.html) |

## ليه دي مشكلة

الـ plugins بتضيف activities و services و receivers و providers بتاعتها لتطبيقك. ولو واحد منهم exported من غير permission، أي تطبيق على الجهاز يقدر يشغّله.

## aegis بيلاقيها إزاي

من الـ APK أو الـ AAB بعد البناء (`aegis --apk app.apk` أو `aegis run --mode apk`): aegis بيقرا اللي هيتنزل فعلاً، بعد ما Gradle وFlutter دمجوا كل حاجة.

نفس المشكلة في الكود، ومعاها مثال: [AEG-A06](AEG-A06.md).

## تصلحها إزاي

اتأكد إن المكوّن لازم يكون public. لو لأ، اعمله override في الـ manifest بتاعك بـ android:exported="false" و tools:replace="android:exported"، أو حدّث الـ plugin.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-B04
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-B04: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
