# قواعد aegis

[English](../README.md)

صفحة لكل قاعدة: ليه دي مشكلة، ومثال aegis بيمسكه ونفس الكود بعد التصليح، وإزاي تقبلها لو مقصودة. الأمثلة متجرّبة: الأول بيتمسك والتاني بيعدّي.

| القاعدة | العنوان | الخطورة |
|---|---|---|
| [AEG-A01](AEG-A01.md) | التطبيق قابل للـ debugging على Android | خطير جداً |
| [AEG-A02](AEG-A02.md) | بيانات التطبيق ممكن تتاخد backup | متوسط |
| [AEG-A03](AEG-A03.md) | مسموح بـ HTTP غير مشفر (Android) | عالي |
| [AEG-A04](AEG-A04.md) | إعدادات network security config ضعيفة | عالي |
| [AEG-A05](AEG-A05.md) | الـ certificate pins انتهت صلاحيتها | متوسط |
| [AEG-A06](AEG-A06.md) | مكوّن exported من غير permission | متوسط |
| [AEG-A07](AEG-A07.md) | الـ R8 (shrinking/obfuscation) مقفول | منخفض |
| [AEG-A08](AEG-A08.md) | نسخة الـ release متوقعة بمفتاح الـ debug | عالي |
| [AEG-A09](AEG-A09.md) | أسرار التوقيع مكشوفة | عالي |
| [AEG-A10](AEG-A10.md) | التطبيق بيدعم إصدارات Android قديمة جداً | منخفض |
| [AEG-A11](AEG-A11.md) | إعداد روابط Android | متوسط |
| [AEG-A12](AEG-A12.md) | قوة صلاحيات مكونات Android | متوسط |
| [AEG-A13](AEG-A13.md) | ارتباط نطاق Android | متوسط |
| [AEG-A14](AEG-A14.md) | حماية Android من اللمس المحجوب والنوافذ المغطية | متوسط |
| [AEG-A15](AEG-A15.md) | PendingIntent قابل للتعديل وجوّاه Intent مش محدد | متوسط |
| [AEG-A16](AEG-A16.md) | الـFileProvider بيشارك أكتر من اللازم | متوسط |
| [AEG-A17](AEG-A17.md) | الـActivity ممكن تتسرق عن طريق الـtask بتاعها | منخفض |
| [AEG-B01](AEG-B01.md) | نسخة Flutter debug (JIT) هي اللي اتبنت | خطير جداً |
| [AEG-B02](AEG-B02.md) | الـ APK قابل للـ debugging | خطير جداً |
| [AEG-B03](AEG-B03.md) | الـ manifest النهائي بيضعّف الـ backup أو أمان الشبكة | عالي |
| [AEG-B04](AEG-B04.md) | مكوّن exported من غير permission في الـmanifest النهائي | متوسط |
| [AEG-B05](AEG-B05.md) | صلاحيات حساسة ضافتها مكتبات | منخفض |
| [AEG-B06](AEG-B06.md) | سر (secret) جوه الـ APK | عالي |
| [AEG-B07](AEG-B07.md) | كود Dart اللي اتشحن مش متعمله obfuscation | منخفض |
| [AEG-B08](AEG-B08.md) | ملف أسرار جوه الـ APK | عالي |
| [AEG-B09](AEG-B09.md) | الـ APK متوقع بشهادة Android Debug | عالي |
| [AEG-B11](AEG-B11.md) | إصدارات Android SDK قديمة في الـ APK | متوسط |
| [AEG-B12](AEG-B12.md) | حماية مكتبات ELF في Android | متوسط |
| [AEG-B13](AEG-B13.md) | أدوات debug جوّه الـAPK | متوسط |
| [AEG-B14](AEG-B14.md) | مكتبة C قديمة جوّه الـAPK | متوسط |
| [AEG-B15](AEG-B15.md) | الـAPK متوقّع بالـv1 scheme بس | عالي |
| [AEG-B16](AEG-B16.md) | الـFileProvider بيشارك أكتر من اللازم | متوسط |
| [AEG-B17](AEG-B17.md) | كود بيتحمّل من برّه التطبيق | عالي |
| [AEG-C01](AEG-C01.md) | مكتبة فيها ثغرات معروفة | عالي |
| [AEG-C02](AEG-C02.md) | مكتبات مش متثبتة على نسخة أو متعمل لها override | منخفض |
| [AEG-C03](AEG-C03.md) | مكتبة متوقفة أو اسمها شبه مكتبة مشهورة | منخفض |
| [AEG-C04](AEG-C04.md) | كود بيتحمّل من برّه التطبيق | عالي |
| [AEG-C05](AEG-C05.md) | Deserialization مش آمن | عالي |
| [AEG-D01](AEG-D01.md) | سر (secret) مكتوب في كود Dart | عالي |
| [AEG-D02](AEG-D02.md) | اتصال غير مشفر في الكود (http:// وws:// وftp:// وMQTT وgRPC) | متوسط |
| [AEG-D03](AEG-D03.md) | التحقق من شهادة TLS مقفول | خطير جداً |
| [AEG-D04](AEG-D04.md) | بيانات حساسة متخزنة من غير تشفير | متوسط |
| [AEG-D05](AEG-D05.md) | تشفير ضعيف | متوسط |
| [AEG-D06](AEG-D06.md) | مفتاح تشفير أو IV ثابت في الكود | عالي |
| [AEG-D07](AEG-D07.md) | أرقام عشوائية متوقعة لقيم أمنية | متوسط |
| [AEG-D08](AEG-D08.md) | بيانات حساسة بتتكتب في الـ logs | متوسط |
| [AEG-D09](AEG-D09.md) | ملف أسرار متضاف كـ asset | عالي |
| [AEG-D10](AEG-D10.md) | الـ WebView بيفتح bridge أو debugging | متوسط |
| [AEG-D11](AEG-D11.md) | استعلام SQL متركّب من متغيرات (SQL injection) | عالي |
| [AEG-D12](AEG-D12.md) | بيانات بتتحط جوّه HTML أو JavaScript بتاع WebView | متوسط |
| [AEG-D13](AEG-D13.md) | أدوات الـdebug داخلة في الـrelease build | متوسط |
| [AEG-D14](AEG-D14.md) | فحص أمني جوّه assert() بس | متوسط |
| [AEG-D15](AEG-D15.md) | الكيبورد ممكن يتعلّم البيانات الحساسة | متوسط |
| [AEG-D16](AEG-D16.md) | بيانات حساسة بتتنسخ على الـclipboard | متوسط |
| [AEG-D17](AEG-D17.md) | بيانات حساسة بتظهر في الإشعارات | منخفض |
| [AEG-D18](AEG-D18.md) | عناصر الـKeychain ممكن تخرج من الجهاز | منخفض |
| [AEG-D19](AEG-D19.md) | بيانات من deep link بتوصل لعملية حساسة من غير تحقق | متوسط |
| [AEG-D20](AEG-D20.md) | مفتاح تشفير متخزن برّه الـKeystore أو الـKeychain | متوسط |
| [AEG-I01](AEG-I01.md) | الـ App Transport Security مقفول (iOS) | عالي |
| [AEG-I02](AEG-I02.md) | استثناء ATS غير آمن | متوسط |
| [AEG-I03](AEG-I03.md) | صلاحية الـ debugging مفعّلة (iOS) | عالي |
| [AEG-I04](AEG-I04.md) | فولدر الـ Documents مكشوف (iOS) | منخفض |
| [AEG-I05](AEG-I05.md) | التحقق من توقيع الـIPA فشل | عالي |
| [AEG-I06](AEG-I06.md) | ملف ممكن يحتوي أسرار متضمّن في الـIPA | عالي |
| [AEG-I07](AEG-I07.md) | الملف التنفيذي على iOS من غير علم PIE في الرأس | متوسط |
| [AEG-I08](AEG-I08.md) | ملف iOS بيطلب ذاكرة قابلة للكتابة والتنفيذ أو stack قابل للتنفيذ | متوسط |
| [AEG-I09](AEG-I09.md) | بيانات تصحيح المصدر لسه موجودة في ملف iOS التنفيذي | منخفض |
| [AEG-I10](AEG-I10.md) | نطاق صلاحيات iOS | متوسط |
| [AEG-I11](AEG-I11.md) | استثناء forward secrecy في ATS | متوسط |
| [AEG-I12](AEG-I12.md) | ربط Universal Links ومعالجة الروابط في iOS | متوسط |
| [AEG-I13](AEG-I13.md) | مكتبة C قديمة جوّه الـIPA | متوسط |
| [AEG-I14](AEG-I14.md) | الـprivacy manifest بتاع iOS ناقص | منخفض |
| [AEG-N01](AEG-N01.md) | إعدادات تجاوز التحقق من TLS | عالي |
| [AEG-N02](AEG-N02.md) | إعدادات WebView غير الآمنة | متوسط |
| [AEG-N03](AEG-N03.md) | مراجعة التشفير في الكود | متوسط |
| [AEG-N04](AEG-N04.md) | إعدادات التخزين وKeychain في الكود | متوسط |
| [AEG-N05](AEG-N05.md) | قواعد استثناء النسخ الاحتياطي وبيانات الملفات | متوسط |
| [AEG-N06](AEG-N06.md) | الوصول إلى Keychain / Keystore وربط البصمة | متوسط |
| [AEG-N07](AEG-N07.md) | تنقل WebView وانكشاف الربط بالكود الأصلي | متوسط |
| [AEG-N08](AEG-N08.md) | سر محتمل مضمّن في الكود | عالي |
| [AEG-N09](AEG-N09.md) | قيمة حساسة مستخدمة في تسجيل السجلات بالكود | عالي |
| [AEG-P05](AEG-P05.md) | Firebase مستخدم من غير App Check | متوسط |
| [AEG-P06](AEG-P06.md) | الـ debug provider بتاع App Check ممكن يوصل للـ release | عالي |
| [AEG-P07](AEG-P07.md) | مفيش certificate pinning فعّال | متوسط |
| [AEG-P08](AEG-P08.md) | البصمة مجرد true/false | متوسط |
| [AEG-P09](AEG-P09.md) | مفيش حماية من الـ screenshots والتسجيل | منخفض |
| [AEG-P10](AEG-P10.md) | بيلد الـ release من غير --obfuscate | متوسط |
| [AEG-P11](AEG-P11.md) | انكشاف الشاشة ولقطات الخلفية | متوسط |
| [AEG-P12](AEG-P12.md) | قواعد أمان Firebase بتسمح لأي حد يوصل للبيانات | خطير جداً |
| [AEG-P13](AEG-P13.md) | تسجيل دخول OAuth بطريقة غير آمنة | عالي |
| [AEG-P14](AEG-P14.md) | حقول حساسة ممكن تقراها خدمات الـaccessibility | منخفض |
| [AEG-P15](AEG-P15.md) | قواعد أمان Firebase أوسع من اللازم | متوسط |
| [AEG-R01](AEG-R01.md) | التطبيق بيكمّل شغله عادي على جهاز متعمله root | عالي |
| [AEG-R02](AEG-R02.md) | التطبيق بيستمر بعد اتصال Frida | عالي |
| [AEG-R03](AEG-R03.md) | التطبيق بيستمر بعد اتصال الـ debugger | متوسط |
| [AEG-R04](AEG-R04.md) | نسخة من التطبيق معاد توقيعها بتشتغل عادي | عالي |
| [AEG-R05](AEG-R05.md) | التطبيق بيكمّل على iOS متعمله jailbreak | عالي |
| [AEG-R06](AEG-R06.md) | تطبيق iOS بيكمّل مع Frida | عالي |
| [AEG-R07](AEG-R07.md) | تطبيق iOS بيكمّل مع الـdebugger | متوسط |
| [AEG-R08](AEG-R08.md) | تطبيق iOS بيكمّل بتوقيع مختلف | عالي |
| [AEG-R09](AEG-R09.md) | سيناريو TLS وpinning أثناء التشغيل | عالي |
| [AEG-R10](AEG-R10.md) | سيناريو تسريب البيانات الحساسة أثناء التشغيل | عالي |
| [AEG-S01](AEG-S01.md) | نطاق تغطية فحص الكود | معلومة |
| [AEG-T01](AEG-T01.md) | جرد SDKs الخاصة بالتتبع | معلومة |

_الصفحة دي متولّدة بـ `dart run tool/rule_pages.dart` من القاعدة في aegis ومثالها في `tool/rule_pages/examples.dart`. التعديل يبقى هناك، مش هنا._
