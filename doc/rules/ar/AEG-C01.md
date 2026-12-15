# AEG-C01: مكتبة فيها ثغرات معروفة

[English](../AEG-C01.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-CODE-3](https://mas.owasp.org/MASVS/controls/MASVS-CODE-3/) | [MASWE-0044](https://mas.owasp.org/MASWE/MASVS-CODE/MASWE-0044/) | [CWE-1395](https://cwe.mitre.org/data/definitions/1395.html) |

## ليه دي مشكلة

فيه نسخة مكتبة في pubspec.lock عليها ثغرة منشورة في قاعدة بيانات OSV.

## aegis بيلاقيها إزاي

aegis بيبعت اسم كل باكيدج ونسخته المقفولة في pubspec.lock لقاعدة بيانات OSV ‏(osv.dev)، ويبلّغ عن اللي ليها ثغرة منشورة. الباكيدجات الخاصة عمرها ما بتتبعت، و`--offline` بيلغي الفحص ده.

## تصلحها إزاي

حدّث المكتبة لنسخة فيها الإصلاح (dart pub upgrade &lt;package>).

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-C01
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-C01: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
