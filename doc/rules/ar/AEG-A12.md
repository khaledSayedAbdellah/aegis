# AEG-A12: قوة صلاحيات مكونات Android

[English](../AEG-A12.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1 | [MASVS-PLATFORM-1](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-1/) | [MASWE-0018](https://mas.owasp.org/MASWE/MASVS-AUTH/MASWE-0018/) | - |

## ليه دي مشكلة

افحص الصلاحيات الفعالة للتطبيق والمكونات وContent Providers، بما فيها القراءة والكتابة منفصلتين.

## مثال

### ❌ بيتمسك

`android/app/src/main/AndroidManifest.xml`

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <permission
        android:name="com.example.shop.ORDERS"
        android:protectionLevel="normal" />
    <application android:label="Shop" android:allowBackup="false">
        <provider
            android:name=".OrdersProvider"
            android:authorities="com.example.shop.orders"
            android:exported="true"
            android:permission="com.example.shop.ORDERS" />
    </application>
</manifest>
```

### ✅ سليم

`android/app/src/main/AndroidManifest.xml`

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <permission
        android:name="com.example.shop.ORDERS"
        android:protectionLevel="signature" />
    <application android:label="Shop" android:allowBackup="false">
        <provider
            android:name=".OrdersProvider"
            android:authorities="com.example.shop.orders"
            android:exported="true"
            android:permission="com.example.shop.ORDERS" />
    </application>
</manifest>
```

## تصلحها إزاي

اقصر الوصول للمكونات الخاصة واستخدم صلاحيات signature للتواصل بين التطبيقات الموثوقة.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-A12
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-A12: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
