# AEG-I02: استثناء ATS غير آمن

[English](../AEG-I02.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L1, L2, R | [MASVS-NETWORK-1](https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/) | [MASWE-0026](https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0026/) | [CWE-326](https://cwe.mitre.org/data/definitions/326.html) |

## ليه دي مشكلة

فيه استثناء ATS بيسمح بـ HTTP أو TLS أقل من 1.2 لـ domain معين.

## مثال

### ❌ بيتمسك

`ios/Runner/Info.plist`

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSExceptionDomains</key>
        <dict>
            <key>legacy.example.com</key>
            <dict>
                <key>NSExceptionAllowsInsecureHTTPLoads</key>
                <true/>
            </dict>
        </dict>
    </dict>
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
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSExceptionDomains</key>
        <dict>
            <key>legacy.example.com</key>
            <dict>
                <key>NSIncludesSubdomains</key>
                <false/>
            </dict>
        </dict>
    </dict>
</dict>
</plist>
```

## تصلحها إزاي

خلي السيرفر يشتغل HTTPS بـ TLS 1.2 أو أعلى، وشيل الاستثناء.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```xml
<!-- aegis:ignore AEG-I02 until:2027-06-30 reason:"ليه مقبولة هنا" -->
```

الـ XML مابيسمحش بتعليق جوه الـ tag. لو السطر اللي aegis بيبلّغ عنه جوه tag مكتوب على كذا سطر، انقل الـ attribute ده لأول سطر في الـ tag، وحط التعليق فوق الـ tag.

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-I02
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-I02: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
