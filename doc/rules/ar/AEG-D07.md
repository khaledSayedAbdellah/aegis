# AEG-D07: أرقام عشوائية متوقعة لقيم أمنية

[English](../AEG-D07.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1, L2, R | [MASVS-CRYPTO-1](https://mas.owasp.org/MASVS/controls/MASVS-CRYPTO-1/) | [MASWE-0012](https://mas.owasp.org/MASWE/MASVS-CRYPTO/MASWE-0012/) | [CWE-338](https://cwe.mitre.org/data/definitions/338.html) |

## ليه دي مشكلة

Random() مش آمن للتشفير، والـ tokens أو الـ OTP أو المفاتيح اللي بتتعمل بيه ممكن تتوقع.

## مثال

### ❌ بيتمسك

`lib/otp.dart`

```dart
import 'dart:math';

String newOtp() => Random().nextInt(999999).toString().padLeft(6, '0');
```

### ✅ سليم

`lib/otp.dart`

```dart
import 'dart:math';

String newOtp() => Random.secure().nextInt(999999).toString().padLeft(6, '0');
```

## تصلحها إزاي

استخدم Random.secure() لأي حاجة ليها علاقة بالأمان.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D07 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D07
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D07: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
