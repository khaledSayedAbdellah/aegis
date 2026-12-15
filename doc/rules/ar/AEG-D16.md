# AEG-D16: بيانات حساسة بتتنسخ على الـclipboard

[English](../AEG-D16.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1, L2, R | [MASVS-PLATFORM-3](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-3/) | [MASWE-0030](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0030/) | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) |

## ليه دي مشكلة

أي حاجة على الـclipboard ممكن التطبيقات والكيبوردات التانية تقراها، وبتتزامن مع أجهزة المستخدم التانية. فأي token أو كلمة سر أو مفتاح بيتنسخ هناك بيبقى برّه سيطرة التطبيق.

## مثال

### ❌ بيتمسك

`lib/share.dart`

```dart
Future<void> copyToken(Session session) =>
    Clipboard.setData(ClipboardData(text: session.accessToken));
```

### ✅ سليم

`lib/share.dart`

```dart
Future<void> copyOrderId(Order order) =>
    Clipboard.setData(ClipboardData(text: order.id));
```

## تصلحها إزاي

ماتنسخش أسرار. ولو المستخدم لازم ينسخ حاجة (زي recovery code)، امسحها بعد وقت قصير وعلّمها إنها sensitive (`ClipDescription.EXTRA_IS_SENSITIVE` على Android 13+، وexpiration للـ`UIPasteboard` على iOS).

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D16 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D16
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D16: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
