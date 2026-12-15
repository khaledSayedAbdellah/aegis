# AEG-D17: بيانات حساسة بتظهر في الإشعارات

[English](../AEG-D17.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| منخفض | L1, L2, R | [MASVS-PLATFORM-3](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-3/) | [MASWE-0037](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0037/) | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) |

## ليه دي مشكلة

الإشعارات بتظهر على شاشة القفل وعلى الساعات المتوصلة، والتطبيقات اللي ليها صلاحية الإشعارات تقدر تقراها. فأي كود أو رصيد أو token في إشعار بيبان من غير فتح الموبايل.

## aegis بيلاقيها إزاي

القاعدة دي بتعرض الإشعارات اللي نصها فيه كود أو مبلغ أو token، بالملف والسطر، علشان حد يراجعها. ومابتفشلش لوحدها: aegis مش قادر يعرف الإشعار هيظهر إزاي.

## تصلحها إزاي

خلّي الأكواد والمبالغ برّه نص الإشعار، أو حط `visibility: NotificationVisibility.secret` (أو `private` مع نسخة public) في `AndroidNotificationDetails`.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-D17
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-D17: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
