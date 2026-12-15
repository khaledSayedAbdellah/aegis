# AEG-D02: اتصال غير مشفر في الكود (http:// وws:// وftp:// وMQTT وgRPC)

[English](../AEG-D02.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط (عالي في L2) | L1, L2, R | [MASVS-NETWORK-1](https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/) | [MASWE-0026](https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0026/) | [CWE-319](https://cwe.mitre.org/data/definitions/319.html) |

## ليه دي مشكلة

أي بيانات بتتبعت على http:// أو ws:// أو ftp:// أو MQTT عادي أو gRPC من غير TLS ممكن تتقرا وتتعدل من أي حد على نفس الشبكة.

## مثال

### ❌ بيتمسك

`lib/api.dart`

```dart
const baseUrl = 'http://api.example.com/v1';
```

### ✅ سليم

`lib/api.dart`

```dart
const baseUrl = 'https://api.example.com/v1';
```

## تصلحها إزاي

استخدم https:// وwss:// وTLS لكل اتصال: `ChannelCredentials.secure()` للـgRPC، و`secure = true` (port 8883) للـMQTT.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D02 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D02
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D02: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
