# AEG-A07: الـ R8 (shrinking/obfuscation) مقفول

[English](../AEG-A07.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| منخفض (متوسط في L2) | L1, L2, R | [MASVS-RESILIENCE-3](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-3/) | [MASWE-0059](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0059/) | [CWE-656](https://cwe.mitre.org/data/definitions/656.html) |

## ليه دي مشكلة

Flutter بيشغّل R8 في الـ release افتراضياً، ولو قفلته كود Java/Kotlin بتاع كل الـ plugins هيبقى مقروء.

## مثال

### ❌ بيتمسك

`android/app/build.gradle`

```groovy
android {
    buildTypes {
        release {
            signingConfig signingConfigs.release
            minifyEnabled false
        }
    }
}
```

### ✅ سليم

`android/app/build.gradle`

```groovy
android {
    buildTypes {
        release {
            signingConfig signingConfigs.release
            minifyEnabled true
            shrinkResources true
        }
    }
}
```

<details><summary>باقي ملفات مشروع المثال</summary>

`android/app/src/main/AndroidManifest.xml`

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:label="Shop" />
</manifest>
```

</details>

## تصلحها إزاي

شيل minifyEnabled false أو isMinifyEnabled = false من الـ release.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```groovy
// aegis:ignore AEG-A07 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-A07
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-A07: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
