# AEG-I12: ربط Universal Links ومعالجة الروابط في iOS

[English](../AEG-I12.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1 | [MASVS-PLATFORM-1](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-1/) | [MASWE-0029](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0029/) | - |

## ليه دي مشكلة

يتحقق AASA عبر HTTPS من السماح لهوية application-identifier داخل الحزمة. لا يثبت صحة توجيه المسارات أو انتشار الإعدادات عبر Apple CDN أو التحقق من الصلاحيات داخل معالجات الروابط. لا تُفتح روابط عشوائية ولا تُنفذ عمليات داخل التطبيق.

## aegis بيلاقيها إزاي

مع IPA ونت، aegis بينزّل ملف apple-app-site-association لكل domain مربوط بالتطبيق، ويتأكد إن التطبيق مذكور فيه. غير كده بيعرض الـ domains للمراجعة.

## تصلحها إزاي

يتحقق AASA عبر HTTPS من السماح لهوية application-identifier داخل الحزمة. لا يثبت صحة توجيه المسارات أو انتشار الإعدادات عبر Apple CDN أو التحقق من الصلاحيات داخل معالجات الروابط. لا تُفتح روابط عشوائية ولا تُنفذ عمليات داخل التطبيق.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-I12
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-I12: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
