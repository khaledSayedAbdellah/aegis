# AEG-D19: بيانات من deep link بتوصل لعملية حساسة من غير تحقق

[English](../AEG-D19.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط (عالي في L2) | L1, L2, R | [MASVS-PLATFORM-1](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-1/) | [MASWE-0029](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0029/) | [CWE-939](https://cwe.mitre.org/data/definitions/939.html) |

## ليه دي مشكلة

أي تطبيق أو صفحة ويب تقدر تفتح التطبيق بـlink هي اللي تختاره. لو قيمة من الـlink ده اتفتحت كـURL، أو اتحمّلت في WebView، أو اتستخدمت كـfile path، أو اتبعتت في request من غير تحقق، يبقى الـlink هو اللي بيقرر التطبيق يعمل إيه: يفتح صفحة phishing، أو يشغّل script في الـWebView، أو يقرا أو يكتب فوق ملف، أو يبعت الـsession بتاعة المستخدم لسيرفر تاني.

## مثال

### ❌ بيتمسك

`lib/links.dart`

```dart
void listen(AppLinks links) {
  links.uriLinkStream.listen((uri) {
    final next = uri.queryParameters['next'];
    if (next != null) launchUrl(Uri.parse(next));
  });
}
```

### ✅ سليم

`lib/links.dart`

```dart
void listen(AppLinks links) {
  links.uriLinkStream.listen((uri) {
    final next = Uri.tryParse(uri.queryParameters['next'] ?? '');
    if (next == null || next.host != 'shop.example.com') return;
    launchUrl(next);
  });
}
```

## تصلحها إزاي

اتحقق من القيمة قبل ما تستخدمها: قارن `uri.host` و`uri.scheme` بـallow-list، وحوّل أسماء الـroutes لشاشات معروفة بدل ما تستخدم الـpath كبيانات، وماتبنيش URL أو file path أو request من بيانات الـlink على طول.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D19 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D19
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D19: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
