# AEG-D20: مفتاح تشفير متخزن برّه الـKeystore أو الـKeychain

[English](../AEG-D20.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط (عالي في L2) | L1, L2, R | [MASVS-STORAGE-1](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/) | [MASWE-0003](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0003/) | [CWE-320](https://cwe.mitre.org/data/definitions/320.html) |

## ليه دي مشكلة

المفتاح اللي متخزن جنب البيانات اللي بيحميها مش بيحمي حاجة: أي حد يقدر يقرا ملفات التطبيق (backup أو جهاز root أو نسخة forensic) هيقرا المفتاح كمان ويفك تشفير كل حاجة.

## مثال

### ❌ بيتمسك

`lib/keys.dart`

```dart
Future<void> createKey(SharedPreferences prefs) async {
  final key = Key.fromSecureRandom(32);
  await prefs.setString('db_key', key.base64);
}
```

### ✅ سليم

`lib/keys.dart`

```dart
Future<void> createKey(FlutterSecureStorage secureStorage) async {
  final key = Key.fromSecureRandom(32);
  await secureStorage.write(key: 'db_key', value: key.base64);
}
```

## تصلحها إزاي

خلّي المفاتيح في Android Keystore أو iOS Keychain (`flutter_secure_storage`)، أو اشتقها وقت الحاجة، وماتكتبهاش أبدًا في SharedPreferences أو Hive أو ملفات.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D20 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D20
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D20: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
