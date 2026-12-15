# AEG-A08: نسخة الـ release متوقعة بمفتاح الـ debug

[English](../AEG-A08.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-RESILIENCE-2](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-2/) | - | [CWE-321](https://cwe.mitre.org/data/definitions/321.html) |

## ليه دي مشكلة

قالب Flutter بيوقّع الـ release بمفتاح الـ debug المعروف. أي حد يقدر يعدّل التطبيق ويوقعه تاني، وفحص التوقيع ملوش لازمة.

## مثال

### ❌ بيتمسك

`android/app/build.gradle.kts`

```kotlin
android {
    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("debug")
        }
    }
}
```

### ✅ سليم

`android/app/build.gradle.kts`

```kotlin
android {
    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("release")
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

اعمل release keystore، واقراه من key.properties (يكون في .gitignore)، وخلي signingConfig = signingConfigs.getByName("release").

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```kotlin
// aegis:ignore AEG-A08 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-A08
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-A08: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
