# AEG-A04: إعدادات network security config ضعيفة

[English](../AEG-A04.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-NETWORK-1](https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/) | [MASWE-0026](https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0026/), [MASWE-0027](https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0027/) | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) |

## ليه دي مشكلة

الـ network security config بيسمح بـ HTTP أو بيثق في شهادات المستخدم، وده بيخلي اعتراض الترافيك بـ proxy سهل جداً.

## مثال

### ❌ بيتمسك

`android/app/src/main/res/xml/network_security_config.xml`

```xml
<network-security-config>
    <base-config>
        <trust-anchors>
            <certificates src="system"/>
            <certificates src="user"/>
        </trust-anchors>
    </base-config>
</network-security-config>
```

### ✅ سليم

`android/app/src/main/res/xml/network_security_config.xml`

```xml
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system"/>
        </trust-anchors>
    </base-config>
    <debug-overrides>
        <trust-anchors>
            <certificates src="user"/>
        </trust-anchors>
    </debug-overrides>
</network-security-config>
```

<details><summary>باقي ملفات مشروع المثال</summary>

`android/app/src/main/AndroidManifest.xml`

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application
        android:label="Shop"
        android:networkSecurityConfig="@xml/network_security_config">
    </application>
</manifest>
```

</details>

## تصلحها إزاي

خلي cleartextTrafficPermitted="false"، وخلي &lt;certificates src="user"/> جوه &lt;debug-overrides> بس.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```xml
<!-- aegis:ignore AEG-A04 until:2027-06-30 reason:"ليه مقبولة هنا" -->
```

الـ XML مابيسمحش بتعليق جوه الـ tag. لو السطر اللي aegis بيبلّغ عنه جوه tag مكتوب على كذا سطر، انقل الـ attribute ده لأول سطر في الـ tag، وحط التعليق فوق الـ tag.

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-A04
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-A04: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
