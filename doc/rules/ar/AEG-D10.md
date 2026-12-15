# AEG-D10: الـ WebView بيفتح bridge أو debugging

[English](../AEG-D10.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1, L2, R | [MASVS-PLATFORM-2](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-2/) | [MASWE-0033](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0033/), [MASWE-0035](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0035/) | [CWE-749](https://cwe.mitre.org/data/definitions/749.html) |

## ليه دي مشكلة

الـ JavaScript channel من غير قيود على التنقل بيخلي أي صفحة يوصلها الـ WebView تنادي على كود التطبيق. وتفعيل الـ debugging بيخلي أي حد يفحص الـ WebView عن طريق USB.

## مثال

### ❌ بيتمسك

`lib/web.dart`

```dart
import 'package:webview_flutter/webview_flutter.dart';

WebViewController help() => WebViewController()
  ..setJavaScriptMode(JavaScriptMode.unrestricted)
  ..addJavaScriptChannel('App', onMessageReceived: (m) => handle(m.message))
  ..loadRequest(Uri.parse('https://help.example.com'));
```

### ✅ سليم

`lib/web.dart`

```dart
import 'package:webview_flutter/webview_flutter.dart';

WebViewController help() => WebViewController()
  ..setJavaScriptMode(JavaScriptMode.unrestricted)
  ..setNavigationDelegate(NavigationDelegate(
    onNavigationRequest: (r) => r.url.startsWith('https://help.example.com/')
        ? NavigationDecision.navigate
        : NavigationDecision.prevent,
  ))
  ..addJavaScriptChannel('App', onMessageReceived: (m) => handle(m.message))
  ..loadRequest(Uri.parse('https://help.example.com'));
```

## تصلحها إزاي

اقفل التنقل على السيرفرات بتاعتك بـ onNavigationRequest أو shouldOverrideUrlLoading، وفعّل الـ debugging في الـ debug بس.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D10 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D10
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D10: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
