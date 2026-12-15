# AEG-P08: البصمة مجرد true/false

[English](../AEG-P08.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L2 | [MASVS-AUTH-2](https://mas.owasp.org/MASVS/controls/MASVS-AUTH-2/) | [MASWE-0020](https://mas.owasp.org/MASWE/MASVS-AUTH/MASWE-0020/), [MASWE-0021](https://mas.owasp.org/MASWE/MASVS-AUTH/MASWE-0021/) | [CWE-287](https://cwe.mitre.org/data/definitions/287.html) |

## ليه دي مشكلة

local_auth بيرجع true أو false بس. بـ Frida النتيجة دي بتتقلب في سطر واحد، فالبصمة اللي مش بتفتح مفتاح في الـ Keystore أو الـ Keychain ممكن تتخطى.

## مثال

### ❌ بيتمسك

`lib/unlock.dart`

```dart
import 'package:local_auth/local_auth.dart';

Future<bool> unlock() =>
    LocalAuthentication().authenticate(localizedReason: 'Unlock');
```

### ✅ سليم

`lib/unlock.dart`

```dart
import 'package:biometric_storage/biometric_storage.dart';
import 'package:local_auth/local_auth.dart';

// The token is stored behind a biometric key: no fingerprint, no token.
Future<String?> unlock() async {
  final ok = await LocalAuthentication().authenticate(
    localizedReason: 'Unlock',
    options: const AuthenticationOptions(biometricOnly: true),
  );
  if (!ok) return null;
  final storage = await BiometricStorage().getStorage('session');
  return storage.read();
}
```

<details><summary>باقي ملفات مشروع المثال</summary>

`pubspec.yaml`

```yaml
name: app
dependencies:
  flutter:
    sdk: flutter
  local_auth: ^2.2.0
  biometric_storage: ^5.0.0
```

</details>

## تصلحها إزاي

اربط البصمة بمفتاح تشفير: استخدم biometric_storage أو flutter_secure_storage مع خيار authentication required، عشان السر ميطلعش غير بعد بصمة حقيقية.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-P08 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-P08
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-P08: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
