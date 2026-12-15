# AEG-P09: مفيش حماية من الـ screenshots والتسجيل

[English](../AEG-P09.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| منخفض | L2 | [MASVS-PLATFORM-3](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-3/) | [MASWE-0038](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0038/) | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) |

## ليه دي مشكلة

الشاشات الحساسة (الرصيد، الـ OTP، الكروت) ممكن تتصور screenshot أو تتسجل أو تظهر في صورة الـ app switcher.

## مثال

### ❌ بيتمسك

`lib/main.dart`

```dart
void main() => runApp(const ShopApp());
```

### ✅ سليم

`lib/main.dart`

```dart
import 'package:screen_protector/screen_protector.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await ScreenProtector.preventScreenshotOn();
  runApp(const ShopApp());
}
```

`pubspec.yaml`

```yaml
name: app
dependencies:
  flutter:
    sdk: flutter
  screen_protector: ^1.4.0
```

## تصلحها إزاي

فعّل FLAG_SECURE على Android (مثلاً بـ screen_protector أو blockScreenCapture بتاع freeRASP)، وخبّي المحتوى في الـ app switcher على iOS.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-P09
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-P09: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
