# AEG-R06: تطبيق iOS بيكمّل مع Frida

[English](../AEG-R06.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | R | [MASVS-RESILIENCE-4](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-4/) | [MASWE-0065](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0065/) | - |

## ليه دي مشكلة

Frida شغّل سكربت جوه عملية التطبيق والتطبيق كمّل.

## aegis بيلاقيها إزاي

مش من الكود: الـ probe بتاع `aegis run --mode ipa` بيشغّل الـ IPA على الـ iPhone أو الـ iPad أو الـ Simulator اللي اخترته، ويعمل الحالة دي، ويشوف التطبيق كمّل ولا وقف.

## تصلحها إزاي

اضبط حماية iOS عشان تقيّد الإجراء المختبَر، وبعدها كرّر فحص iOS.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-R06
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-R06: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
