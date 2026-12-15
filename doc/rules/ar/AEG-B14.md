# AEG-B14: مكتبة C قديمة جوّه الـAPK

[English](../AEG-B14.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط (عالي في L2) | L1, L2, R | [MASVS-CODE-3](https://mas.owasp.org/MASVS/controls/MASVS-CODE-3/) | [MASWE-0044](https://mas.owasp.org/MASWE/MASVS-CODE/MASWE-0044/) | [CWE-1395](https://cwe.mitre.org/data/definitions/1395.html) |

## ليه دي مشكلة

المكتبات الـnative اللي داخلة في التطبيق (OpenSSL وzlib وlibpng وlibcurl) بيبقى معاها نسخ خاصة بيها من مكتبات C دي. والنسخ القديمة بتفضل فيها ثغرات اتصلحت من سنين، ومفيش dependency manager بيبلّغ عنها.

## aegis بيلاقيها إزاي

من الـ APK أو الـ AAB بعد البناء (`aegis --apk app.apk` أو `aegis run --mode apk`): aegis بيقرا اللي هيتنزل فعلاً، بعد ما Gradle وFlutter دمجوا كل حاجة.

## تصلحها إزاي

حدّث الـSDK أو المكتبة الـnative اللي جايبة النسخة دي لـversion متبنية على نسخة مدعومة، أو ابنيها بنفسك على نسخة حديثة.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-B14
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-B14: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
