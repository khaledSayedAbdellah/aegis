# AEG-I04: فولدر الـ Documents مكشوف (iOS)

[English](../AEG-I04.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| منخفض (متوسط في L2) | L1, L2, R | [MASVS-STORAGE-2](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-2/) | [MASWE-0002](https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0002/) | [CWE-552](https://cwe.mitre.org/data/definitions/552.html) |

## ليه دي مشكلة

UIFileSharingEnabled أو LSSupportsOpeningDocumentsInPlace بيخلوا فولدر Documents بتاع التطبيق ظاهر في تطبيق Files و Finder.

## مثال

### ❌ بيتمسك

`ios/Runner/Info.plist`

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>UIFileSharingEnabled</key>
    <true/>
</dict>
</plist>
```

### ✅ سليم

`ios/Runner/Info.plist`

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>UIFileSharingEnabled</key>
    <false/>
</dict>
</plist>
```

## تصلحها إزاي

اقفلهم إلا لو مشاركة الملفات ميزة مقصودة، ومتخزنش tokens أو قواعد بيانات في Documents.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```xml
<!-- aegis:ignore AEG-I04 until:2027-06-30 reason:"ليه مقبولة هنا" -->
```

الـ XML مابيسمحش بتعليق جوه الـ tag. لو السطر اللي aegis بيبلّغ عنه جوه tag مكتوب على كذا سطر، انقل الـ attribute ده لأول سطر في الـ tag، وحط التعليق فوق الـ tag.

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-I04
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-I04: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
