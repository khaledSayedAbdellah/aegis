# AEG-D12: بيانات بتتحط جوّه HTML أو JavaScript بتاع WebView

[English](../AEG-D12.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط (عالي في L2) | L1, L2, R | [MASVS-PLATFORM-2](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-2/) | [MASWE-0035](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0035/) | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) |

## ليه دي مشكلة

الـHTML أو الـJavaScript اللي بيتبني بلزق قيمة جوّاه بينفّذ أي حاجة في القيمة دي. لو القيمة جاية من المستخدم أو deep link أو الشبكة، تقدر تشغّل script خاص بيها في الـWebView، وتوصل للصفحة والـcookies وأي JavaScript bridge للتطبيق.

## مثال

### ❌ بيتمسك

`lib/greet.dart`

```dart
Future<void> greet(WebViewController web, String name) =>
    web.runJavaScript('showGreeting("$name")');
```

### ✅ سليم

`lib/greet.dart`

```dart
import 'dart:convert';

Future<void> greet(WebViewController web, String name) =>
    web.runJavaScript('showGreeting(${jsonEncode(name)})');
```

## تصلحها إزاي

اعمل encode للقيم قبل ما تحطها: `jsonEncode(value)` للـJavaScript، و`htmlEscape.convert(value)` للـHTML. والأحسن تبعت البيانات عن طريق JavaScript channel أو `postMessage` بدل ما تبني كود.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D12 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D12
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D12: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
