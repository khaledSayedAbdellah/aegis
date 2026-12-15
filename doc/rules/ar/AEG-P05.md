# AEG-P05: Firebase مستخدم من غير App Check

[English](../AEG-P05.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L2, R | [MASVS-RESILIENCE-2](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-2/) | [MASWE-0056](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0056/), [MASWE-0054](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0054/) | [CWE-346](https://cwe.mitre.org/data/definitions/346.html) |

## ليه دي مشكلة

من غير App Check، أي script أو تطبيق معدّل يقدر ينادي Firestore و Storage و Functions و Auth بتوعك باستخدام المفاتيح اللي جوه الـ APK.

## مثال

### ❌ بيتمسك

`pubspec.yaml`

```yaml
name: app
dependencies:
  flutter:
    sdk: flutter
  firebase_core: ^3.0.0
  cloud_firestore: ^5.0.0
```

### ✅ سليم

`pubspec.yaml`

```yaml
name: app
dependencies:
  flutter:
    sdk: flutter
  firebase_core: ^3.0.0
  cloud_firestore: ^5.0.0
  firebase_app_check: ^0.3.0
```

## تصلحها إزاي

ضيف Firebase App Check (firebase_app_check أو firebase-appcheck-playintegrity أو FirebaseAppCheck أو @react-native-firebase/app-check أو firebase/app-check) بـ Play Integrity على Android و App Attest مع DeviceCheck على iOS، راقب الأرقام، وبعدين فعّل الـ enforcement.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-P05
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-P05: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
