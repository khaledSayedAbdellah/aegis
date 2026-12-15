# AEG-P14: حقول حساسة ممكن تقراها خدمات الـaccessibility

[English](../AEG-P14.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| منخفض | L1, L2, R | [MASVS-PLATFORM-3](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-3/) | [MASWE-0040](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0040/) | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) |

## ليه دي مشكلة

خدمات الـaccessibility بتقرا اللي على الشاشة، والبرامج الضارة كتير بتطلب الصلاحية دي. فأرقام الكروت والهوية اللي بتظهر في حقول عادية ممكن تتقري وتتبعت. والـaccessibility لازم تفضل شغّالة، فالـrule دي بتعرض الحقول للمراجعة بدل ما تفشل.

## aegis بيلاقيها إزاي

القاعدة دي بتعرض حقول الكروت والهوية اللي خدمات الـ accessibility تقدر تقراها، بالملف والسطر، علشان حد يراجعها. ومابتفشلش لوحدها: الـ accessibility لازم تفضل شغالة.

## تصلحها إزاي

على Android حط `android:accessibilityDataSensitive="yes"` (API 34) على الحقول دي، وفي Flutter اخفي القيمة (`obscureText`) أو حط الحقل جوّه `Semantics(obscured: true)` في الأماكن اللي قارئ الشاشة مش محتاج فيها الأرقام.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-P14
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-P14: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
