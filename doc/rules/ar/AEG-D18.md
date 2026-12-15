# AEG-D18: عناصر الـKeychain ممكن تخرج من الجهاز

[English](../AEG-D18.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| منخفض | L1, L2, R | [MASVS-STORAGE-1](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/) | [MASWE-0001](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0001/) | [CWE-312](https://cwe.mitre.org/data/definitions/312.html) |

## ليه دي مشكلة

العناصر اللي بتتخزن بـflutter_secure_storage بـaccessibility مش `_this_device`، أو كـsynchronizable، بتدخل في الـbackups المتشفّرة وiCloud Keychain، وممكن تترجع على جهاز تاني.

## مثال

### ❌ بيتمسك

`lib/storage.dart`

```dart
const storage = FlutterSecureStorage(
  iOptions: IOSOptions(synchronizable: true),
);
```

### ✅ سليم

`lib/storage.dart`

```dart
const storage = FlutterSecureStorage(
  iOptions: IOSOptions(
    accessibility: KeychainAccessibility.first_unlock_this_device,
  ),
);
```

<details><summary>باقي ملفات مشروع المثال</summary>

`pubspec.yaml`

```yaml
name: app
dependencies:
  flutter:
    sdk: flutter
  flutter_secure_storage: ^9.0.0
```

</details>

## تصلحها إزاي

استخدم `KeychainAccessibility.first_unlock_this_device` أو `unlocked_this_device`، وسيب `synchronizable` مقفول للـtokens والمفاتيح.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D18 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D18
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D18: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
