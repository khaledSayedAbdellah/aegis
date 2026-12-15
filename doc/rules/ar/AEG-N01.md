# AEG-N01: إعدادات تجاوز التحقق من TLS

[English](../AEG-N01.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1 | [MASVS-NETWORK-1](https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/) | [MASWE-0027](https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0027/) | - |

## ليه دي مشكلة

كشف أنماط قبول جميع الشهادات وتجاوز أخطاء الشهادات في الكود النيتيف وJavaScript/TypeScript.

## مثال

### ❌ بيتمسك

`android/app/src/main/kotlin/com/example/shop/Net.kt`

```kotlin
fun client(): OkHttpClient = OkHttpClient.Builder()
    .hostnameVerifier(HostnameVerifier { _, _ -> true })
    .build()
```

### ✅ سليم

`android/app/src/main/kotlin/com/example/shop/Net.kt`

```kotlin
fun client(): OkHttpClient = OkHttpClient.Builder().build()
```

## تصلحها إزاي

استخدم التحقق من الشهادة واسم المضيف الذي توفره المنصة واحذف callbacks المتساهلة.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```kotlin
// aegis:ignore AEG-N01 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-N01
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-N01: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
