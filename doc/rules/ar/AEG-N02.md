# AEG-N02: إعدادات WebView غير الآمنة

[English](../AEG-N02.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1 | [MASVS-PLATFORM-2](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-2/) | [MASWE-0034](https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0034/), [MASWE-0026](https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0026/) | - |

## ليه دي مشكلة

افحص mixed content والوصول للملفات المحلية وإعدادات WebView الأصلية.

## مثال

### ❌ بيتمسك

`android/app/src/main/kotlin/com/example/shop/Help.kt`

```kotlin
fun setUp(web: WebView) {
    web.settings.allowUniversalAccessFromFileURLs = true
}
```

### ✅ سليم

`android/app/src/main/kotlin/com/example/shop/Help.kt`

```kotlin
fun setUp(web: WebView) {
    web.settings.allowUniversalAccessFromFileURLs = false
}
```

## تصلحها إزاي

عطّل الوصول للملفات المحلية عبر origins مختلفة وmixed content، واقصر التنقل على مصادر موثوقة.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```kotlin
// aegis:ignore AEG-N02 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-N02
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-N02: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
