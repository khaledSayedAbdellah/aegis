# AEG-B15: الـAPK متوقّع بالـv1 scheme بس

[English](../AEG-B15.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-RESILIENCE-2](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-2/) | [MASWE-0057](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0057/) | [CWE-347](https://cwe.mitre.org/data/definitions/347.html) |

## ليه دي مشكلة

Android من 5 لـ7 بيقبل APK متوقّع بـv1 (JAR) بس، وثغرة Janus بتخلّي APK متعدّل يحتفظ بنفس التوقيع. فمستخدمين النسخ دي ممكن ياخدوا تطبيق متلاعب فيه وشكله أصلي.

## aegis بيلاقيها إزاي

من الـ APK أو الـ AAB بعد البناء (`aegis --apk app.apk` أو `aegis run --mode apk`): aegis بيقرا اللي هيتنزل فعلاً، بعد ما Gradle وFlutter دمجوا كل حاجة.

## تصلحها إزاي

وقّع بـapksigner بالـv2 أو v3 scheme (الـAndroid Gradle Plugin بيعمل كده تلقائي)، أو ارفع `minSdk` لـ24.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-B15
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-B15: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
