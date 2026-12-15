# AEG-P07: مفيش certificate pinning فعّال

[English](../AEG-P07.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط | L2 | [MASVS-NETWORK-2](https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-2/) | [MASWE-0028](https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0028/) | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) |

## ليه دي مشكلة

من غير pinning، أي CA متثبتة أو مخترقة تسمح للمهاجم يقرا ويعدّل الـ API traffic. والـ pinning اللي لسه بيثق في شهادات النظام ممكن يتخطى بنفس الطريقة.

## مثال

### ❌ بيتمسك

`lib/api.dart`

```dart
import 'dart:io';

HttpClient createClient() => HttpClient();
```

### ✅ سليم

`lib/api.dart`

```dart
import 'dart:io';

HttpClient createClient(List<int> serverCertificate) {
  final context = SecurityContext()
    ..setTrustedCertificatesBytes(serverCertificate);
  return HttpClient(context: context);
}
```

## تصلحها إزاي

اعمل pinning للسيرفرات بتاعتك: &lt;pin-set> في network_security_config.xml و NSPinnedDomains على iOS، أو HttpClient بـ SecurityContext(withTrustedRoots: false) ومعاه الشهادة بتاعتك.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-P07
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-P07: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
