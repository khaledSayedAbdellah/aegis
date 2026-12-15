# AEG-R05: التطبيق بيكمّل على iOS متعمله jailbreak

[English](../AEG-R05.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | R | [MASVS-RESILIENCE-1](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-1/) | [MASWE-0051](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0051/) | - |

## ليه دي مشكلة

الفحص اتأكد من صلاحيات root على جهاز iOS المختار ورصد استمرار التشغيل.

## aegis بيلاقيها إزاي

مش من الكود: الـ probe بتاع `aegis run --mode ipa` بيشغّل الـ IPA على الـ iPhone أو الـ iPad أو الـ Simulator اللي اخترته، ويعمل الحالة دي، ويشوف التطبيق كمّل ولا وقف.

## تصلحها إزاي

اضبط حماية iOS عشان تقيّد الإجراء المختبَر، وبعدها كرّر فحص iOS.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-R05
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-R05: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
