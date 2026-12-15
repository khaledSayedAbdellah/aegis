# AEG-P06: الـ debug provider بتاع App Check ممكن يوصل للـ release

[English](../AEG-P06.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-RESILIENCE-2](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-2/) | [MASWE-0056](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0056/) | [CWE-489](https://cwe.mitre.org/data/definitions/489.html) |

## ليه دي مشكلة

الـ debug provider بيتخطى الـ attestation. لو مش محصور في الـ debug بس، App Check مش هيحمي حاجة في الـ production.

## مثال

### ❌ بيتمسك

`lib/main.dart`

```dart
Future<void> startAppCheck() => FirebaseAppCheck.instance.activate(
      androidProvider: AndroidProvider.debug,
    );
```

### ✅ سليم

`lib/main.dart`

```dart
import 'package:flutter/foundation.dart';

Future<void> startAppCheck() => FirebaseAppCheck.instance.activate(
      androidProvider:
          kDebugMode ? AndroidProvider.debug : AndroidProvider.playIntegrity,
    );
```

<details><summary>باقي ملفات مشروع المثال</summary>

`pubspec.yaml`

```yaml
name: app
dependencies:
  flutter:
    sdk: flutter
  firebase_core: ^3.0.0
  firebase_app_check: ^0.3.0
```

</details>

## تصلحها إزاي

اختار الـ provider حسب kDebugMode، مثلاً: androidProvider: kDebugMode ? AndroidProvider.debug : AndroidProvider.playIntegrity.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-P06 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-P06
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-P06: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
