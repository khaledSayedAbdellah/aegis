# AEG-D04: بيانات حساسة متخزنة من غير تشفير

[English](../AEG-D04.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط (عالي في L2) | L1, L2, R | [MASVS-STORAGE-1](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/) | [MASWE-0001](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0001/) | [CWE-312](https://cwe.mitre.org/data/definitions/312.html) |

## ليه دي مشكلة

الـ SharedPreferences و GetStorage و Hive العادي ملفات مش متشفرة. على جهاز rooted أو من الـ backup ممكن تتقري على طول.

## مثال

### ❌ بيتمسك

`lib/session.dart`

```dart
import 'package:shared_preferences/shared_preferences.dart';

Future<void> saveToken(String token) async {
  final prefs = await SharedPreferences.getInstance();
  await prefs.setString('auth_token', token);
}
```

### ✅ سليم

`lib/session.dart`

```dart
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

Future<void> saveToken(String token) async {
  const storage = FlutterSecureStorage();
  await storage.write(key: 'auth_token', value: token);
}
```

## تصلحها إزاي

خزّن الـ tokens والباسوردات والـ PIN في flutter_secure_storage (Keychain و Keystore)، أو Hive متشفر والمفتاح بتاعه في الـ secure storage.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D04 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D04
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D04: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
