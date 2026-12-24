# AEG-R09: التطبيق بيقبل شهادة TLS متبدلة

[English](../AEG-R09.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| عالي | L1 | [MASVS-NETWORK-1](https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/), [MASVS-NETWORK-2](https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-2/) | [MASWE-0027](https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0027/), [MASWE-0028](https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0028/) | - |

## ليه دي مشكلة

aegis بيشغّل التطبيق بعد ما يبدّل شهادة السيرفر بشهادة تانية. لو التطبيق لسه بيبعت طلباته، يبقى أي مهاجم على الشبكة يقدر يقراها ويعدّلها.

## aegis بيلاقيها إزاي

`aegis run` بيفتح التطبيق على الـ Android emulator اللي عليه root، أو على الـ iOS Simulator مع `--mode ipa`، ويبدّل شهادة كل سيرفر بيكلّمه. الـ pinning بيتفحص للسيرفرات اللي في `network_test: pinned_hosts`. التفاصيل في [the network test](../../network-test.md). على iPhone حقيقي، مع `aegis run --runtime-scenario` بس: [the runtime scenario](../../runtime-security.md).

## تصلحها إزاي

ارفض الشهادات غير الموثوقة وطبق pinning على النطاقات المحددة.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-R09
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-R09: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
