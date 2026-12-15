# AEG-N04: إعدادات التخزين وKeychain في الكود

[English](../AEG-N04.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1 | [MASVS-STORAGE-1](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/) | [MASWE-0001](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0001/), [MASWE-0002](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0002/) | - |

## ليه دي مشكلة

كشف ضعف إتاحة Keychain والملفات غير المحمية والتخزين المتاح للتطبيقات الأخرى على Android، والكتابة المباشرة لمتغيرات حساسة في AsyncStorage أو تخزين الويب.

## مثال

### ❌ بيتمسك

`ios/Runner/Keychain.swift`

```swift
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrAccessible as String: kSecAttrAccessibleAlways,
]
```

### ✅ سليم

`ios/Runner/Keychain.swift`

```swift
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
]
```

## تصلحها إزاي

اختر حماية البيانات وKeychain ACLs المناسبة لنموذج التهديد واقصر التخزين على التطبيق.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```swift
// aegis:ignore AEG-N04 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-N04
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-N04: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
