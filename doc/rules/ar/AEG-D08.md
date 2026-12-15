# AEG-D08: بيانات حساسة بتتكتب في الـ logs

[English](../AEG-D08.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1, L2, R | [MASVS-STORAGE-2](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-2/) | [MASWE-0005](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0005/) | [CWE-532](https://cwe.mitre.org/data/definitions/532.html) |

## ليه دي مشكلة

الـ logs بتفضل في logcat وتقارير الـ crash. أي token أو باسورد بيتطبع فيها بيتسرب لأي حد عنده USB أو لأي SDK تاني. والـ LogInterceptor بتاع Dio بيطبع الـ Authorization header.

## مثال

### ❌ بيتمسك

`lib/login.dart`

```dart
void onLogin(String token) {
  print('login ok, token=$token');
}
```

### ✅ سليم

`lib/login.dart`

```dart
import 'package:flutter/foundation.dart';

void onLogin(String token) {
  if (kDebugMode) debugPrint('login ok');
}
```

## تصلحها إزاي

متطبعش أسرار في الـ logs أبداً. حط أي logging جوه `if (kDebugMode)`، وضيف LogInterceptor في الـ debug بس.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D08 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D08
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D08: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
