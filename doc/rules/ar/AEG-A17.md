# AEG-A17: الـActivity ممكن تتسرق عن طريق الـtask بتاعها

[English](../AEG-A17.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| منخفض | L1, L2, R | [MASVS-PLATFORM-1](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-1/) | - | [CWE-1021](https://cwe.mitre.org/data/definitions/1021.html) |

## ليه دي مشكلة

الـtaskAffinity المخصص مع singleTask، أو allowTaskReparenting، بيخلّي تطبيق تاني يحط شاشاته جوّه الـtask بتاع تطبيقك على Android أقدم من 11 (StrandHogg)، فتظهر شاشة login مزيفة كأنها من تطبيقك.

## مثال

### ❌ بيتمسك

`android/app/src/main/AndroidManifest.xml`

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:label="Shop" android:allowBackup="false">
        <activity
            android:name=".MainActivity"
            android:exported="true"
            android:launchMode="singleTask"
            android:taskAffinity="com.example.shop.task">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
```

### ✅ سليم

`android/app/src/main/AndroidManifest.xml`

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:label="Shop" android:allowBackup="false">
        <activity
            android:name=".MainActivity"
            android:exported="true"
            android:launchMode="singleTask">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
```

## تصلحها إزاي

حط `android:taskAffinity=""` على الـactivities الـexported، وابعد عن `allowTaskReparenting`، أو ارفع `minSdk` لـ30.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```xml
<!-- aegis:ignore AEG-A17 until:2027-06-30 reason:"ليه مقبولة هنا" -->
```

الـ XML مابيسمحش بتعليق جوه الـ tag. لو السطر اللي aegis بيبلّغ عنه جوه tag مكتوب على كذا سطر، حط التعليق فوق الـ tag.

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-A17
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-A17: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
