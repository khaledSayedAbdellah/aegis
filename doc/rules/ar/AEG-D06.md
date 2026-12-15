# AEG-D06: مفتاح تشفير أو IV ثابت في الكود

[English](../AEG-D06.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-CRYPTO-2](https://mas.owasp.org/MASVS/controls/MASVS-CRYPTO-2/) | [MASWE-0013](https://mas.owasp.org/MASWE/MASVS-CRYPTO/MASWE-0013/), [MASWE-0014](https://mas.owasp.org/MASWE/MASVS-CRYPTO/MASWE-0014/) | [CWE-321](https://cwe.mitre.org/data/definitions/321.html) |

## ليه دي مشكلة

المفتاح أو الـ IV المكتوب في الكود واحد في كل الأجهزة وممكن يتطلع من الـ binary، يعني التشفير مش بيحمي حاجة.

## مثال

### ❌ بيتمسك

`lib/vault.dart`

```dart
import 'package:encrypt/encrypt.dart';

final key = Key.fromUtf8('my32lengthsupersecretnooneknows1');
```

### ✅ سليم

`lib/vault.dart`

```dart
import 'package:encrypt/encrypt.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

Future<Key> loadKey() async {
  const secureStorage = FlutterSecureStorage();
  var saved = await secureStorage.read(key: 'vault_key');
  if (saved == null) {
    saved = Key.fromSecureRandom(32).base64;
    await secureStorage.write(key: 'vault_key', value: saved);
  }
  return Key.fromBase64(saved);
}
```

## تصلحها إزاي

اعمل المفاتيح وقت التشغيل (Key.fromSecureRandom أو Random.secure())، وخزنها في flutter_secure_storage، واستخدم IV عشوائي جديد مع كل عملية تشفير.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D06 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D06
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D06: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
