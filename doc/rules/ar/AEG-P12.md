# AEG-P12: قواعد أمان Firebase بتسمح لأي حد يوصل للبيانات

[English](../AEG-P12.md)

| الخطورة | البروفايلات | MASVS | MASWE | CWE |
|---|---|---|---|---|
| خطير جداً | L1, L2, R | [MASVS-AUTH-1](https://mas.owasp.org/MASVS/controls/MASVS-AUTH-1/) | - | [CWE-862](https://cwe.mitre.org/data/definitions/862.html) |

## ليه دي مشكلة

قواعد أمان Firebase هي اللي بتحدد مين يقدر يقرا ويكتب في قاعدة البيانات والـstorage مباشرة من غير التطبيق. لو فيه قاعدة بتسمح لأي حد على كل البيانات، أي حد يعرف الـproject id من التطبيق يقدر يقرا أو يغيّر أو يمسح أي حاجة.

## مثال

### ❌ بيتمسك

`firestore.rules`

```js
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if true;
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
    match /users/{uid} {
      allow read, write: if request.auth != null && request.auth.uid == uid;
    }
  }
}
```

## تصلحها إزاي

اسمح لكل collection أو path بس للمستخدمين اللي هو بتاعهم، مثلًا `allow read, write: if request.auth != null && request.auth.uid == userId;`، وجرّب القواعد على Firebase emulator. وغيّر قواعد test mode قبل الـrelease.

## لو مقصودة

لو المشكلة مقصودة، اكتب السبب ولحد إمتى. لحد اليوم ده مش هتتحسب في السكور، والتقارير هتعرضها تحت "استثناءات مقبولة".

على السطر اللي aegis بيبلّغ عنه، أو على السطر اللي فوقه:

```js
// aegis:ignore AEG-P12 until:2027-06-30 reason:"ليه مقبولة هنا"
```

أو لكل اللي القاعدة بتلاقيه، في `aegis.yaml`:

```yaml
ignore:
  - rule: AEG-P12
    until: 2027-06-30
    reason: ليه مقبولة هنا
```

علشان تقفل القاعدة خالص: `rules: {AEG-P12: false}`. التفاصيل في [Exceptions](../../../README.md#exceptions).

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
