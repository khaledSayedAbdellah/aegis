# AEG-C02: مكتبات مش متثبتة على نسخة أو متعمل لها override

[English](../AEG-C02.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| منخفض | L1, L2, R | [MASVS-CODE-3](https://mas.owasp.org/MASVS/controls/MASVS-CODE-3/) | [MASWE-0044](https://mas.owasp.org/MASWE/MASVS-CODE/MASWE-0044/) | [CWE-1357](https://cwe.mitre.org/data/definitions/1357.html) |

## ليه دي مشكلة

مكتبات الـ git من غير ref بتاخد أي حاجة تترفع بعد كده، والـ dependency_overrides بتبدّل النسخ اللي اتراجعت من غير ما تحس.

## مثال

### ❌ بيتمسك

`pubspec.yaml`

```yaml
name: app
dependencies:
  flutter:
    sdk: flutter
  my_fork:
    git:
      url: https://github.com/example/my_fork.git
```

### ✅ سليم

`pubspec.yaml`

```yaml
name: app
dependencies:
  flutter:
    sdk: flutter
  my_fork:
    git:
      url: https://github.com/example/my_fork.git
      ref: 6f1c2b9d0e4a8f3c7b5d1e9a2c4f6b8d0e1a3c5f
```

## تصلحها إزاي

ثبّت مكتبات الـ git على commit معين (ref: &lt;sha>)، وشيل الـ dependency_overrides قبل الـ release.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-C02
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-C02: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
