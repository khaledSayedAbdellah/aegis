# AEG-D13: أدوات الـdebug داخلة في الـrelease build

[English](../AEG-D13.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1, L2, R | [MASVS-RESILIENCE-4](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-4/) | [MASWE-0061](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0061/), [MASWE-0063](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0063/) | [CWE-489](https://cwe.mitre.org/data/definitions/489.html) |

## ليه دي مشكلة

أدوات فحص الشبكة والـdebug (Alice وChucker وStetho وFlipper وLeakCanary وDevicePreview) بتسجّل الـrequests والـresponses والـtokens، وبعضها بيعرضها جوّه التطبيق أو في notification. لو دخلت الـrelease، البيانات دي بتبقى مكشوفة على موبايل كل مستخدم، لأي حد ماسك الموبايل أو بيعمله debug.

## مثال

### ❌ بيتمسك

`lib/main.dart`

```dart
import 'package:alice/alice.dart';

final alice = Alice();
```

### ✅ سليم

`lib/main.dart`

```dart
import 'package:flutter/foundation.dart';
import 'package:alice/alice.dart';

final alice = kDebugMode ? Alice() : null;
```

<details><summary>باقي ملفات مشروع المثال</summary>

`pubspec.yaml`

```yaml
name: app
dependencies:
  flutter:
    sdk: flutter
  alice: ^1.0.0
```

</details>

## تصلحها إزاي

خلّيها في الـdebug builds بس: `dev_dependencies` وفحص `kDebugMode` في Dart، و`debugImplementation` في Gradle، ومع Chucker استخدم `library-no-op` للـrelease.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D13 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D13
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D13: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
