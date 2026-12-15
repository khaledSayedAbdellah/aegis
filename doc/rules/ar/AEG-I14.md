# AEG-I14: الـprivacy manifest بتاع iOS ناقص

[English](../AEG-I14.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| منخفض | L1, L2, R | [MASVS-PRIVACY-1](https://mas.owasp.org/MASVS/controls/MASVS-PRIVACY-1/) | [MASWE-0073](https://mas.owasp.org/MASWE/MASVS-PRIVACY/MASWE-0073/) | - |

## ليه دي مشكلة

من 2024، Apple بتطلب ملف PrivacyInfo.xcprivacy يوضّح ليه كود التطبيق نفسه بيستخدم APIs معينة (UserDefaults، وتواريخ الملفات، ومساحة الديسك، ووقت تشغيل الجهاز). والتطبيقات اللي من غيره بتترفض، والتصريحات دي هي اللي المستخدمين بيشوفوها عن استخدام البيانات.

## مثال

### ❌ بيتمسك

`ios/Runner/AppDelegate.swift`

```swift
let onboarded = UserDefaults.standard.bool(forKey: "onboarded")
```

### ✅ سليم

`ios/Runner/AppDelegate.swift`

```swift
let onboarded = UserDefaults.standard.bool(forKey: "onboarded")
```

`ios/Runner/PrivacyInfo.xcprivacy`

```
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>NSPrivacyAccessedAPITypes</key>
    <array>
        <dict>
            <key>NSPrivacyAccessedAPIType</key>
            <string>NSPrivacyAccessedAPICategoryUserDefaults</string>
            <key>NSPrivacyAccessedAPITypeReasons</key>
            <array>
                <string>CA92.1</string>
            </array>
        </dict>
    </array>
</dict>
</plist>
```

<details><summary>باقي ملفات مشروع المثال</summary>

`ios/Runner/Info.plist`

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict/>
</plist>
```

</details>

## تصلحها إزاي

ضيف `PrivacyInfo.xcprivacy` للـRunner target في Xcode، وصرّح بكل category من الـrequired-reason APIs مع الـreason code بتاعها. الـplugins بتيجي بالـmanifests بتاعتها.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```swift
// aegis:ignore AEG-I14 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-I14
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-I14: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
