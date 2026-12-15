# AEG-N08: سر محتمل مضمّن في الكود

[English](../AEG-N08.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1 | [MASVS-STORAGE-1](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/) | [MASWE-0004](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0004/) | - |

## ليه دي مشكلة

فحص أنماط كود Kotlin (بما فيها KMP) وJava وSwift وObjective-C وJavaScript/TypeScript. تطابق الأنماط لا يمثل تحليلًا كاملًا لتدفق البيانات أو إثباتًا لتشغيل الحماية فعليًا.

## مثال

### ❌ بيتمسك

`android/app/src/main/kotlin/com/example/shop/Api.kt`

```kotlin
object Api {
    const val apiSecret = "q8Zr2LwX9vT4mN7pK1sB"
}
```

### ✅ سليم

`android/app/src/main/kotlin/com/example/shop/Api.kt`

```kotlin
object Api {
    // The key stays on your server. The app asks it for a short-lived token.
    fun token(session: Session) = session.post("/token")
}
```

## تصلحها إزاي

احذف الأسرار المكتوبة في الكود، واستخدم بيانات اعتماد على الخادم أو التخزين الآمن حسب الحاجة.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```kotlin
// aegis:ignore AEG-N08 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-N08
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-N08: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
