# AEG-R09: سيناريو TLS وpinning أثناء التشغيل

[English](../AEG-R09.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1 | [MASVS-NETWORK-1](https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/), [MASVS-NETWORK-2](https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-2/) | [MASWE-0027](https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0027/), [MASWE-0028](https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0028/) | - |

## ليه دي مشكلة

راقب الاتصالات مع استبدال الشهادة باستخدام سيناريو اختبار محدد.

## aegis بيلاقيها إزاي

مع `aegis run --runtime-scenario` بس: aegis بيشغّل السيناريو اللي كاتبه في `aegis.yaml` من ورا proxy بيعترض الترافيك، ويبلّغ عن الـ hosts اللي قدر يقرا الترافيك بتاعها. التفاصيل في [the runtime scenario](../../runtime-security.md).

## تصلحها إزاي

ارفض الشهادات غير الموثوقة وطبق pinning على النطاقات المحددة.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-R09
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-R09: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
