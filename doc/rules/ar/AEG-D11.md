# AEG-D11: استعلام SQL متركّب من متغيرات (SQL injection)

[English](../AEG-D11.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-CODE-4](https://mas.owasp.org/MASVS/controls/MASVS-CODE-4/) | [MASWE-0050](https://mas.owasp.org/MASWE/MASVS-CODE/MASWE-0050/) | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) |

## ليه دي مشكلة

أي قيمة بتتحط جوّه نص الـSQL بتبقى جزء من الاستعلام نفسه. لو القيمة دي ممكن تيجي من المستخدم أو deep link أو الشبكة أو تطبيق تاني، تقدر تغيّر الاستعلام بيعمل إيه: تقرا بيانات تانية، أو تتخطى فحص، أو تمسح بيانات.

## مثال

### ❌ بيتمسك

`lib/users.dart`

```dart
Future<List<Map>> findUser(Database db, String name) =>
    db.rawQuery("SELECT * FROM users WHERE name = '$name'");
```

### ✅ سليم

`lib/users.dart`

```dart
Future<List<Map>> findUser(Database db, String name) =>
    db.rawQuery('SELECT * FROM users WHERE name = ?', [name]);
```

## تصلحها إزاي

حط `?` في الـSQL وابعت القيمة لوحدها: `rawQuery('SELECT * FROM users WHERE id = ?', [id])`، أو `query('users', where: 'id = ?', whereArgs: [id])`، أو الاستعلامات الـtyped و`Variable` في drift.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D11 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D11
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D11: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
