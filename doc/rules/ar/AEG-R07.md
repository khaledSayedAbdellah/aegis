# AEG-R07: تطبيق iOS بيكمّل مع الـdebugger

[English](../AEG-R07.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | R | [MASVS-RESILIENCE-4](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-4/) | [MASWE-0064](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0064/) | - |

## ليه دي مشكلة

LLDB اتصل بعملية التطبيق والتطبيق كمّل.

## aegis بيلاقيها إزاي

مش من الكود: الـ probe بتاع `aegis run --mode ipa` بيشغّل الـ IPA على الـ iPhone أو الـ iPad أو الـ Simulator اللي اخترته، ويعمل الحالة دي، ويشوف التطبيق كمّل ولا وقف.

## تصلحها إزاي

اضبط حماية iOS عشان تقيّد الإجراء المختبَر، وبعدها كرّر فحص iOS.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-R07
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-R07: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
