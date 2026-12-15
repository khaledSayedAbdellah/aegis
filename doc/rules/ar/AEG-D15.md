# AEG-D15: الكيبورد ممكن يتعلّم البيانات الحساسة

[English](../AEG-D15.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1, L2, R | [MASVS-STORAGE-2](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-2/) | [MASWE-0036](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0036/) | [CWE-524](https://cwe.mitre.org/data/definitions/524.html) |

## ليه دي مشكلة

الكيبورد بيتعلّم اللي المستخدم بيكتبه علشان يقترحه بعدين، وفيه كيبوردات بتبعته للسيرفرات بتاعتها. فكلمة السر أو الـPIN أو رقم الكارت لو اتكتبوا في حقل الاقتراحات والتصحيح فيه شغّالين، ممكن يتخزنوا في قاموس الكيبورد أو على الـcloud.

## مثال

### ❌ بيتمسك

`lib/pay.dart`

```dart
final card = TextField(
  decoration: InputDecoration(labelText: 'Card number'),
);
```

### ✅ سليم

`lib/pay.dart`

```dart
final card = TextField(
  enableSuggestions: false,
  autocorrect: false,
  decoration: InputDecoration(labelText: 'Card number'),
);
```

## تصلحها إزاي

استخدم `obscureText: true` لكلمات السر والـPIN. وللحقول الحساسة التانية حط `enableSuggestions: false` و`autocorrect: false` و`enableIMEPersonalizedLearning: false`.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-D15 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D15
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D15: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
