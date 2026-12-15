# AEG-R10: سيناريو تسريب البيانات الحساسة أثناء التشغيل

[English](../AEG-R10.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1 | [MASVS-STORAGE-2](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-2/) | [MASWE-0005](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0005/), [MASWE-0030](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0030/), [MASWE-0001](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0001/) | - |

## ليه دي مشكلة

ابحث في سجلات التشغيل والحافظة وتخزين التطبيق المجمع عن علامات تجريبية محددة.

## aegis بيلاقيها إزاي

مع `aegis run --runtime-scenario` بس: السيناريو بيكتب في التطبيق أسرار تجريبية انت بتختارها، وبعدها aegis بيدوّر عليها في الـ logs والـ clipboard وتخزين التطبيق. التفاصيل في [the runtime scenario](../../runtime-security.md).

## تصلحها إزاي

احذف البيانات الحساسة من السجلات والحافظة وشفّر التخزين الدائم وحدد نطاقه.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-R10
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-R10: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
