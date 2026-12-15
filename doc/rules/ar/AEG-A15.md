# AEG-A15: PendingIntent قابل للتعديل وجوّاه Intent مش محدد

[English](../AEG-A15.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1, L2, R | [MASVS-PLATFORM-1](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-1/) | [MASWE-0032](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0032/) | [CWE-927](https://cwe.mitre.org/data/definitions/927.html) |

## ليه دي مشكلة

التطبيق اللي بيستلم PendingIntent قابل للتعديل يقدر يكمّل الـIntent اللي جوّاه. ولو الـIntent ده مش محدد component معيّن، ممكن يتبعت بهوية وصلاحيات تطبيقك لأي component فيه، حتى اللي مش exported.

## مثال

### ❌ بيتمسك

`android/app/src/main/kotlin/com/example/shop/Notify.kt`

```kotlin
fun openOrderIntent(context: Context): PendingIntent {
    val intent = Intent("com.example.shop.OPEN_ORDER")
    return PendingIntent.getActivity(context, 0, intent, PendingIntent.FLAG_MUTABLE)
}
```

### ✅ سليم

`android/app/src/main/kotlin/com/example/shop/Notify.kt`

```kotlin
fun openOrderIntent(context: Context): PendingIntent {
    val intent = Intent(context, MainActivity::class.java)
    return PendingIntent.getActivity(context, 0, intent, PendingIntent.FLAG_IMMUTABLE)
}
```

<details><summary>باقي ملفات مشروع المثال</summary>

`android/app/build.gradle`

```groovy
android {
    defaultConfig {
        targetSdkVersion 30
    }
}
```

</details>

## تصلحها إزاي

ضيف `PendingIntent.FLAG_IMMUTABLE`، ولو لازم يكون قابل للتعديل (inline replies أو bubbles)، حدد الـIntent اللي جوّاه بـ`setClass` أو `setComponent`.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```kotlin
// aegis:ignore AEG-A15 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-A15
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-A15: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
