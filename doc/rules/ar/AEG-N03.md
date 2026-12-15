# AEG-N03: مراجعة التشفير في الكود

[English](../AEG-N03.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1 | [MASVS-CRYPTO-1](https://mas.owasp.org/MASVS/controls/MASVS-CRYPTO-1/) | [MASWE-0007](https://mas.owasp.org/MASWE/MASVS-CRYPTO/MASWE-0007/) | - |

## ليه دي مشكلة

حدد الاختيارات الصريحة لخوارزميات ضعيفة واعرض hashing وrandom الملتبسة كمؤشرات.

## مثال

### ❌ بيتمسك

`android/app/src/main/kotlin/com/example/shop/Crypto.kt`

```kotlin
fun cipher(): Cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
```

### ✅ سليم

`android/app/src/main/kotlin/com/example/shop/Crypto.kt`

```kotlin
fun cipher(): Cipher = Cipher.getInstance("AES/GCM/NoPadding")
```

## تصلحها إزاي

استخدم تشفيرًا حديثًا موثقًا ومولدات عشوائية تشفيرية للعمليات الحساسة.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```kotlin
// aegis:ignore AEG-N03 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-N03
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-N03: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
