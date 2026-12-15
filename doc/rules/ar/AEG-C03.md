# AEG-C03: مكتبة متوقفة أو اسمها شبه مكتبة مشهورة

[English](../AEG-C03.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| منخفض | L1, L2, R | [MASVS-CODE-3](https://mas.owasp.org/MASVS/controls/MASVS-CODE-3/) | - | [CWE-1104](https://cwe.mitre.org/data/definitions/1104.html) |

## ليه دي مشكلة

المكتبة المتوقفة مش هتاخد أي إصلاحات تاني، ولا حتى إصلاحات أمنية. والمكتبة اللي اسمها بيفرق حرف واحد عن مكتبة مشهورة ممكن تكون غلطة في الكتابة، أو نسخة متعمّلة مخصوص علشان تصطاد الغلطة دي وفيها كود تاني.

## مثال

### ❌ بيتمسك

`pubspec.yaml`

```yaml
name: app
dependencies:
  flutter:
    sdk: flutter
  shared_preference: ^2.2.0
```

### ✅ سليم

`pubspec.yaml`

```yaml
name: app
dependencies:
  flutter:
    sdk: flutter
  shared_preferences: ^2.2.0
```

## تصلحها إزاي

انقل للمكتبة البديلة اللي pub.dev بيقترحها أو لبديل متحدّث، وراجع الأسامي الشبيهة مع المكتبة اللي كنت تقصدها قبل ما تشغّل الكود بتاعها.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-C03
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-C03: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
