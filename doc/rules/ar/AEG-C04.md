# AEG-C04: كود بيتحمّل من برّه التطبيق

[English](../AEG-C04.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-CODE-4](https://mas.owasp.org/MASVS/controls/MASVS-CODE-4/) | [MASWE-0049](https://mas.owasp.org/MASWE/MASVS-CODE/MASWE-0049/) | [CWE-94](https://cwe.mitre.org/data/definitions/94.html) |

## ليه دي مشكلة

الكود اللي بيتحمّل وقت التشغيل من التخزين أو من تحميل أو من نص بيعدّي من غير مراجعة المتجر ومن غير توقيع التطبيق. وأي حد يقدر يكتب الملف أو النص ده، سواء تطبيق تاني أو مهاجم على الشبكة أو سيرفر تحديثات ضار، بيشغّل كود بصفة تطبيقك.

## مثال

### ❌ بيتمسك

`android/app/src/main/kotlin/com/example/shop/Plugins.kt`

```kotlin
fun loadPlugin(context: Context): Class<*> {
    val dex = File(context.getExternalFilesDir(null), "plugin.dex")
    val loader = DexClassLoader(dex.path, context.codeCacheDir.path, null, context.classLoader)
    return loader.loadClass("com.example.Plugin")
}
```

### ✅ سليم

`android/app/src/main/kotlin/com/example/shop/Plugins.kt`

```kotlin
fun loadPlugin(): Class<*> = Class.forName("com.example.shop.Plugin")
```

## تصلحها إزاي

خلّي الكود جوّه التطبيق، واستخدم Play Feature Delivery للأجزاء الاختيارية، وماتعملش `eval` لأي بيانات. ولو الكود لازم يتنزّل، اتأكد من توقيعه قبل ما تحمّله، وخزّنه في التخزين الخاص بالتطبيق.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```kotlin
// aegis:ignore AEG-C04 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-C04
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-C04: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
