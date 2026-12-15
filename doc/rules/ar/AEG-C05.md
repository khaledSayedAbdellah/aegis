# AEG-C05: Deserialization مش آمن

[English](../AEG-C05.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-CODE-4](https://mas.owasp.org/MASVS/controls/MASVS-CODE-4/) | [MASWE-0050](https://mas.owasp.org/MASWE/MASVS-CODE/MASWE-0050/) | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) |

## ليه دي مشكلة

الـJava serialization والـXMLDecoder والـNSKeyedUnarchiver من غير secure coding، وأي APIs شبههم، بيبنوا أي classes البيانات بتطلبها. لو البيانات دي جاية من تطبيق تاني أو من النت أو من ملف مشترك، يبقى المهاجم هو اللي بيختار الـobjects: يقدر يغيّر حالة التطبيق (يخلّي يوزر admin)، أو يشغّل كود عن طريق classes موجودة أصلاً في التطبيق.

## مثال

### ❌ بيتمسك

`android/app/src/main/kotlin/com/example/shop/Share.kt`

```kotlin
fun readUser(intent: Intent): Any? {
    val bytes = Base64.getDecoder().decode(intent.getStringExtra("user"))
    return ObjectInputStream(ByteArrayInputStream(bytes)).readObject()
}
```

### ✅ سليم

`android/app/src/main/kotlin/com/example/shop/Share.kt`

```kotlin
fun readUser(intent: Intent): User? =
    intent.getStringExtra("user")?.let { Json.decodeFromString<User>(it) }
```

## تصلحها إزاي

ابعت بيانات عادية (JSON أو Protocol Buffers) وحوّلها للـtypes اللي انت مستنيها. ولو لازم تعمل deserialize لـobjects، حدّد الـclasses المسموحة: ObjectInputFilter أو resolveClass على Android، وunarchivedObject(ofClass:from:) مع secure coding على iOS، وgetSerializableExtra(name, Class) من Android 13 وطالع.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```kotlin
// aegis:ignore AEG-C05 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-C05
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-C05: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
