# AEG-A09: أسرار التوقيع مكشوفة

[English](../AEG-A09.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-STORAGE-1](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/) | [MASWE-0004](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0004/) | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) |

## ليه دي مشكلة

باسوردات الـ keystore في build.gradle، أو ملفات keystore و key.properties مش متضافة لـ .gitignore، بتخلي أي حد يوقّع تطبيقات باسمك.

## مثال

### ❌ بيتمسك

`android/app/build.gradle`

```groovy
android {
    signingConfigs {
        release {
            storeFile file("upload-keystore.jks")
            storePassword "Tr0ub4dor-and-3"
            keyAlias "upload"
        }
    }
}
```

### ✅ سليم

`android/app/build.gradle`

```groovy
def keystoreProperties = new Properties()
keystoreProperties.load(new FileInputStream(rootProject.file("key.properties")))

android {
    signingConfigs {
        release {
            storeFile file(keystoreProperties['storeFile'])
            storePassword keystoreProperties['storePassword']
            keyAlias keystoreProperties['keyAlias']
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

اقرا الباسوردات من key.properties أو environment variables، وضيف key.properties و *.jks و *.keystore لـ .gitignore.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```groovy
// aegis:ignore AEG-A09 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-A09
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-A09: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
