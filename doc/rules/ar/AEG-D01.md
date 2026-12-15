# AEG-D01: سر (secret) مكتوب في كود Dart

[English](../AEG-D01.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-STORAGE-1](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/) | [MASWE-0004](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0004/) | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) |

## ليه دي مشكلة

الـ strings بتتخزن زي ما هي جوه libapp.so. الـ --obfuscate مش بيخفيها، وأمر strings على الـ APK بيطلعها في ثواني.

## مثال

### ❌ بيتمسك

`lib/api.dart`

```dart
const apiSecret = 'q8Zr2LwX9vT4mN7pK1sB';
```

### ✅ سليم

`lib/api.dart`

```dart
// The key stays on your server. The app gets a short-lived token from it.
Future<String> fetchToken(Session session) => session.post('/token');
```

## تصلحها إزاي

انقل الأسرار للـ backend. والمفاتيح اللي لازم تكون في التطبيق (Maps أو Firebase) اقفلها على الـ package name والـ SHA-1 والـ bundle id من الـ console بتاعها.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D01 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D01
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D01: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
