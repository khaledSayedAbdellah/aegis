# AEG-P10: بيلد الـ release من غير --obfuscate

[English](../AEG-P10.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | R | [MASVS-RESILIENCE-3](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-3/) | [MASWE-0059](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0059/) | [CWE-656](https://cwe.mitre.org/data/definitions/656.html) |

## ليه دي مشكلة

من غير --obfuscate، أسماء الكلاسات والـ methods في libapp.so بتبقى مقروءة، وده بيسهّل إن حد يلاقي فحوصات الأمان ويعطلها.

## مثال

### ❌ بيتمسك

`.github/workflows/release.yml`

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: flutter build appbundle --release
```

### ✅ سليم

`.github/workflows/release.yml`

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: flutter build appbundle --release --obfuscate --split-debug-info=build/symbols
```

<details><summary>باقي ملفات مشروع المثال</summary>

`lib/main.dart`

```dart
void main() {}
```

</details>

## تصلحها إزاي

اعمل بيلد الـ release بـ --obfuscate --split-debug-info=build/symbols، واحتفظ بالـ symbols عشان تقرا تقارير الـ crash.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```yaml
# aegis:ignore AEG-P10 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-P10
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-P10: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
