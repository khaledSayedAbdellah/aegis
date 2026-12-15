# AEG-N09: قيمة حساسة مستخدمة في تسجيل السجلات بالكود

[English](../AEG-N09.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1 | [MASVS-STORAGE-2](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-2/) | [MASWE-0005](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0005/) | - |

## ليه دي مشكلة

فحص أنماط كود Kotlin (بما فيها KMP) وJava وSwift وObjective-C وJavaScript/TypeScript. تطابق الأنماط لا يمثل تحليلًا كاملًا لتدفق البيانات أو إثباتًا لتشغيل الحماية فعليًا.

## مثال

### ❌ بيتمسك

`android/app/src/main/kotlin/com/example/shop/Login.kt`

```kotlin
fun onLogin(token: String) {
    Log.d("Login", "token=$token")
}
```

### ✅ سليم

`android/app/src/main/kotlin/com/example/shop/Login.kt`

```kotlin
fun onLogin(token: String) {
    if (BuildConfig.DEBUG) Log.d("Login", "login ok")
}
```

## تصلحها إزاي

احذف القيم الحساسة من التسجيلات وراجع الوصول إلى سجلات الإنتاج.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```kotlin
// aegis:ignore AEG-N09 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-N09
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-N09: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
