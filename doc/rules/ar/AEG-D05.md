# AEG-D05: تشفير ضعيف

[English](../AEG-D05.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1, L2, R | [MASVS-CRYPTO-1](https://mas.owasp.org/MASVS/controls/MASVS-CRYPTO-1/) | [MASWE-0007](https://mas.owasp.org/MASWE/MASVS-CRYPTO/MASWE-0007/), [MASWE-0008](https://mas.owasp.org/MASWE/MASVS-CRYPTO/MASWE-0008/) | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) |

## ليه دي مشكلة

MD5 و SHA-1 مكسورين لأي استخدام أمني، و ECB mode بيكشف أنماط البيانات الأصلية.

## مثال

### ❌ بيتمسك

`lib/sign.dart`

```dart
import 'dart:convert';
import 'package:crypto/crypto.dart';

String digest(String payload) => md5.convert(utf8.encode(payload)).toString();
```

### ✅ سليم

`lib/sign.dart`

```dart
import 'dart:convert';
import 'package:crypto/crypto.dart';

String digest(String payload) =>
    sha256.convert(utf8.encode(payload)).toString();
```

## تصلحها إزاي

استخدم SHA-256 أو أقوى للـ hashing، و Argon2 أو PBKDF2 للباسوردات، و AES-GCM للتشفير.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D05 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D05
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D05: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
