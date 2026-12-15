# AEG-A01: التطبيق قابل للـ debugging على Android

[English](../AEG-A01.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| خطير جداً | L1, L2, R | [MASVS-RESILIENCE-4](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-4/) | [MASWE-0063](https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0063/) | [CWE-489](https://cwe.mitre.org/data/definitions/489.html) |

## ليه دي مشكلة

لو نسخة الـ release قابلة للـ debugging، أي حد يقدر يوصل debugger ويقرا الذاكرة ويتخطى أي فحص.

## مثال

### ❌ بيتمسك

`android/app/src/main/AndroidManifest.xml`

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:debuggable="true" android:label="Shop">
    </application>
</manifest>
```

### ✅ سليم

`android/app/src/main/AndroidManifest.xml`

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:label="Shop" android:allowBackup="false">
    </application>
</manifest>
```

## تصلحها إزاي

شيل android:debuggable من AndroidManifest.xml، ومتخليش debuggable أو isDebuggable بـ true في الـ release.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```xml
<!-- aegis:ignore AEG-A01 until:2027-06-30 reason:"ليه مقبولة هنا" -->
```

الـ XML مابيسمحش بتعليق جوه الـ tag. لو السطر اللي aegis بيبلّغ عنه جوه tag مكتوب على كذا سطر، انقل الـ attribute ده لأول سطر في الـ tag، وحط التعليق فوق الـ tag.

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-A01
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-A01: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
