# AEG-A10: التطبيق بيدعم إصدارات Android قديمة جداً

[English](../AEG-A10.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| منخفض (متوسط في L2) | L1, L2, R | [MASVS-CODE-1](https://mas.owasp.org/MASVS/controls/MASVS-CODE-1/) | [MASWE-0041](https://mas.owasp.org/MASWE/MASVS-CODE/MASWE-0041/) | [CWE-1104](https://cwe.mitre.org/data/definitions/1104.html) |

## ليه دي مشكلة

إصدارات Android أقل من 7.0 (API 24) ناقصها إصلاحات أمنية مهمة، زي عدم الثقة في شهادات المستخدم افتراضياً.

## مثال

### ❌ بيتمسك

`android/app/build.gradle`

```groovy
android {
    defaultConfig {
        minSdkVersion 21
    }
}
```

### ✅ سليم

`android/app/build.gradle`

```groovy
android {
    defaultConfig {
        minSdkVersion 24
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

ارفع الـ minSdk لـ 24 أو أكتر.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```groovy
// aegis:ignore AEG-A10 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-A10
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-A10: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
