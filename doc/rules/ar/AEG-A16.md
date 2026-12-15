# AEG-A16: الـFileProvider بيشارك أكتر من اللازم

[English](../AEG-A16.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1, L2, R | [MASVS-PLATFORM-1](https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-1/) | [MASWE-0018](https://mas.owasp.org/MASWE/MASVS-AUTH/MASWE-0018/) | [CWE-552](https://cwe.mitre.org/data/definitions/552.html) |

## ليه دي مشكلة

مسارات الـFileProvider بتحدد الملفات اللي ممكن تتدّي لتطبيقات تانية. الـroot-path أو مسار زي `.` أو `/` بيغطي كل تخزين التطبيق أو الجهاز، فأي URI غلط أو مقصود ممكن يكشف قواعد البيانات والـtokens والملفات الخاصة.

## مثال

### ❌ بيتمسك

`android/app/src/main/res/xml/file_paths.xml`

```xml
<paths>
    <root-path name="root" path="" />
</paths>
```

### ✅ سليم

`android/app/src/main/res/xml/file_paths.xml`

```xml
<paths>
    <cache-path name="shared" path="shared/" />
</paths>
```

## تصلحها إزاي

شارك فولدر واحد مخصص، زي `<cache-path name="shared" path="shared/"/>`، وانسخ فيه بس الملفات اللي عايز تشاركها.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```xml
<!-- aegis:ignore AEG-A16 until:2027-06-30 reason:"ليه مقبولة هنا" -->
```

الـ XML مابيسمحش بتعليق جوه الـ tag. لو السطر اللي aegis بيبلّغ عنه جوه tag مكتوب على كذا سطر، انقل الـ attribute ده لأول سطر في الـ tag، وحط التعليق فوق الـ tag.

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-A16
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-A16: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
