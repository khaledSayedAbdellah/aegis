# AEG-P15: قواعد أمان Firebase أوسع من اللازم

[English](../AEG-P15.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| متوسط (عالي في L2) | L1, L2, R | [MASVS-AUTH-1](https://mas.owasp.org/MASVS/controls/MASVS-AUTH-1/) | - | [CWE-285](https://cwe.mitre.org/data/definitions/285.html) |

## ليه دي مشكلة

القاعدة اللي بتسمح لأي مستخدم مسجّل يوصل لكل البيانات، أو لأي حد يكتب في path، مش بتحمي حاجة، لأن أي حد يقدر يعمل حساب في التطبيق.

## مثال

### ❌ بيتمسك

`firestore.rules`

```js
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /feedback/{id} {
      allow create;
    }
  }
}
```

### ✅ سليم

`firestore.rules`

```js
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /feedback/{id} {
      allow create: if request.auth != null;
    }
  }
}
```

## تصلحها إزاي

اتأكد من صاحب البيانات في كل قاعدة (`request.auth.uid == userId`)، وافحص البيانات اللي بتتكتب (`request.resource.data`)، واسمح بالكتابة من غير تسجيل دخول بس في الأماكن اللي محتاجاها، مع حدود للحجم والحقول.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```js
// aegis:ignore AEG-P15 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-P15
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-P15: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
