# AEG-D14: فحص أمني جوّه assert() بس

[English](../AEG-D14.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1, L2, R | [MASVS-CODE-4](https://mas.owasp.org/MASVS/controls/MASVS-CODE-4/) | - | [CWE-693](https://cwe.mitre.org/data/definitions/693.html) |

## ليه دي مشكلة

الـassert() بيشتغل في الـdebug builds بس، والـrelease build بيشيله هو واللي جوّاه. فأي فحص صلاحية أو session أو integrity موجود في assert بس، بيعدّي وانت بتجرّب، ومش موجود في التطبيق اللي المستخدمين شغّالين عليه.

## مثال

### ❌ بيتمسك

`lib/transfer.dart`

```dart
Future<void> transfer(Session session, int amount) async {
  assert(session.hasPermission('transfer'));
  await session.send(amount);
}
```

### ✅ سليم

`lib/transfer.dart`

```dart
Future<void> transfer(Session session, int amount) async {
  if (!session.hasPermission('transfer')) throw StateError('not allowed');
  await session.send(amount);
}
```

## تصلحها إزاي

خلّي القرار بـ`if` يوقف العملية (return أو throw أو رسالة خطأ)، واستخدم assert() لأخطاء البرمجة بس.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D14 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D14
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D14: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
