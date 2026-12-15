# AEG-P13: تسجيل دخول OAuth بطريقة غير آمنة

[English](../AEG-P13.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1, L2, R | [MASVS-AUTH-1](https://mas.owasp.org/MASVS/controls/MASVS-AUTH-1/) | - | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) |

## ليه دي مشكلة

التطبيقات مش بتقدر تخبّي سر، والـredirect ممكن تطبيقات تانية تستقبله. الـimplicit flow بيحط الـtoken في لينك الـredirect، والـclient secret جوّه التطبيق بيبقى مكشوف، والـcode flow من غير PKCE بيخلّي أي تطبيق تاني يسجّل نفس الـscheme ياخد الكود.

## مثال

### ❌ بيتمسك

`lib/auth.dart`

```dart
const signInUrl =
    'https://id.example.com/authorize?response_type=token&client_id=shop';
```

### ✅ سليم

`lib/auth.dart`

```dart
String signInUrl(String challenge) =>
    'https://id.example.com/authorize?response_type=code&client_id=shop'
    '&code_challenge=$challenge&code_challenge_method=S256';
```

## تصلحها إزاي

استخدم authorization code مع PKCE (`flutter_appauth`، أو `code_challenge` بـS256)، وخلّي الـclient secrets على السيرفر بتاعك، واستخدم https App Links أو Universal Links للـredirect.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```dart
// aegis:ignore AEG-P13 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-P13
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-P13: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
