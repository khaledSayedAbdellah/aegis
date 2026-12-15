# AEG-D09: ملف أسرار متضاف كـ asset

[English](../AEG-D09.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-STORAGE-1](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/) | [MASWE-0004](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0004/) | [CWE-540](https://cwe.mitre.org/data/definitions/540.html) |

## ليه دي مشكلة

الـ assets ملفات عادية جوه الـ APK/IPA. أي ملف .env أو service-account أو private key متضاف ممكن أي حد يفك الضغط ويقراه.

## مثال

### ❌ بيتمسك

`pubspec.yaml`

```yaml
name: app
dependencies:
  flutter:
    sdk: flutter
flutter:
  assets:
    - .env
```

`.env`

```
API_URL=https://api.example.com
```

### ✅ سليم

`pubspec.yaml`

```yaml
name: app
dependencies:
  flutter:
    sdk: flutter
flutter:
  assets:
    - assets/images/
```

## تصلحها إزاي

شيل الملف من flutter: assets. استخدم --dart-define للإعدادات العادية، وخلي الأسرار الحقيقية على السيرفر.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D09
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D09: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
