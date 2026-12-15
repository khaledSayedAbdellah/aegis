# AEG-R04: نسخة من التطبيق معاد توقيعها بتشتغل عادي

[English](../AEG-R04.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | R | [MASVS-RESILIENCE-2](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-2/) | [MASWE-0057](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0057/) | - |

## ليه دي مشكلة

aegis ركّب نسخة متوقّعة بمفتاح تاني ورصد استمرار التشغيل، وMASVS-RESILIENCE-2 بيطلب إن التطبيق يتأكد من توقيعه أو سلامته.

## aegis بيلاقيها إزاي

مش من الكود: الـ probe بتاع `aegis run --mode apk` (أو `aab`) بيثبّت الـ APK على emulator، ويعمل الحالة دي، ويشوف التطبيق كمّل ولا وقف. وجود باكيدج RASP في الكود مش بيتحسب غير لما التطبيق يرد فعلاً.

## تصلحها إزاي

ضيف حماية وقت التشغيل (RASP) بترد على الحالة دي — freeRASP أو منتج تجاري — وخليها توقف التطبيق أو تقيّده، مش تبلّغ بس. وبعدين شغّل aegis run --mode apk تاني عشان تتأكد إنها بترد.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-R04
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-R04: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
