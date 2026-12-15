# AEG-A06: مكوّن exported من غير permission

[English](../AEG-A06.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1, L2, R | [MASVS-PLATFORM-1](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-1/) | [MASWE-0018](https://mas.owasp.org/MASWE/MASVS-AUTH/MASWE-0018/) | [CWE-926](https://cwe.mitre.org/data/definitions/926.html) |

## ليه دي مشكلة

أي تطبيق على الجهاز يقدر يشغّل activity أو service أو receiver أو provider لو كان exported ومن غير permission.

## مثال

### ❌ بيتمسك

`android/app/src/main/AndroidManifest.xml`

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:label="Shop">
        <service
            android:name=".SyncService"
            android:exported="true" />
    </application>
</manifest>
```

### ✅ سليم

`android/app/src/main/AndroidManifest.xml`

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:label="Shop" android:allowBackup="false">
        <service
            android:name=".SyncService"
            android:exported="false" />
    </application>
</manifest>
```

## تصلحها إزاي

خلي android:exported="false" إلا لو لازم يكون public، ولو public احميه بـ android:permission.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```xml
<!-- aegis:ignore AEG-A06 until:2027-06-30 reason:"ليه مقبولة هنا" -->
```

الـ XML مابيسمحش بتعليق جوه الـ tag. لو السطر اللي aegis بيبلّغ عنه جوه tag مكتوب على كذا سطر، حط التعليق فوق الـ tag.

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-A06
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-A06: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
