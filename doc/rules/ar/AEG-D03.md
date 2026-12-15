# AEG-D03: التحقق من شهادة TLS مقفول

[English](../AEG-D03.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| خطير جداً | L1, L2, R | [MASVS-NETWORK-1](https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/) | [MASWE-0027](https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0027/) | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) |

## ليه دي مشكلة

الـ callback اللي بيرجع true دايماً بيقبل أي شهادة، يعني أي proxy (زي Burp أو mitmproxy) يقدر يقرا كل الترافيك.

## مثال

### ❌ بيتمسك

`lib/api.dart`

```dart
import 'dart:io';

HttpClient createClient() => HttpClient()
  ..badCertificateCallback = (cert, host, port) => true;
```

### ✅ سليم

`lib/api.dart`

```dart
import 'dart:io';

HttpClient createClient() => HttpClient();
```

## تصلحها إزاي

شيل الـ callback ده. لو عندك سيرفر تطوير بشهادة self-signed، خليه في الـ debug بس بشرط kDebugMode، أو اعمل pinning للشهادة المتوقعة.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D03 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D03
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D03: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
