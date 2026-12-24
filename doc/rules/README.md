# aegis rules

[العربي](ar/README.md)

One page per rule: why it matters, an example that aegis reports and the same code fixed, and how to accept it. The examples are tested: the first is reported and the second passes.

| Rule | Title | Severity |
|---|---|---|
| [AEG-A01](AEG-A01.md) | Android app is debuggable | critical |
| [AEG-A02](AEG-A02.md) | App data can be backed up | medium |
| [AEG-A03](AEG-A03.md) | Cleartext HTTP traffic allowed (Android) | high |
| [AEG-A04](AEG-A04.md) | Weak network security config | high |
| [AEG-A05](AEG-A05.md) | Certificate pins have expired | medium |
| [AEG-A06](AEG-A06.md) | Exported component without permission | medium |
| [AEG-A07](AEG-A07.md) | R8 shrinking/obfuscation disabled | low |
| [AEG-A08](AEG-A08.md) | Release build signed with the debug key | high |
| [AEG-A09](AEG-A09.md) | Signing secrets exposed | high |
| [AEG-A10](AEG-A10.md) | Very old Android versions supported | low |
| [AEG-A11](AEG-A11.md) | Android link configuration | medium |
| [AEG-A12](AEG-A12.md) | Android component permission strength | medium |
| [AEG-A13](AEG-A13.md) | Android domain association | medium |
| [AEG-A14](AEG-A14.md) | Android obscured-touch and overlay protection | medium |
| [AEG-A15](AEG-A15.md) | Mutable PendingIntent with an implicit Intent | medium |
| [AEG-A16](AEG-A16.md) | FileProvider shares too much | medium |
| [AEG-A17](AEG-A17.md) | Activity can be hijacked through its task | low |
| [AEG-B01](AEG-B01.md) | A debug (JIT) Flutter build was shipped | critical |
| [AEG-B02](AEG-B02.md) | The APK is debuggable | critical |
| [AEG-B03](AEG-B03.md) | Final manifest weakens backup or network security | high |
| [AEG-B04](AEG-B04.md) | Exported component without permission in the final manifest | medium |
| [AEG-B05](AEG-B05.md) | Sensitive permissions added by libraries | low |
| [AEG-B06](AEG-B06.md) | Secret inside the APK | high |
| [AEG-B07](AEG-B07.md) | The shipped Dart code is not obfuscated | low |
| [AEG-B08](AEG-B08.md) | Secret file shipped inside the APK | high |
| [AEG-B09](AEG-B09.md) | APK signed with the Android debug certificate | high |
| [AEG-B11](AEG-B11.md) | Old Android SDK levels in the APK | medium |
| [AEG-B12](AEG-B12.md) | Android native ELF hardening | medium |
| [AEG-B13](AEG-B13.md) | Debug tools inside the APK | medium |
| [AEG-B14](AEG-B14.md) | Outdated C library inside the APK | medium |
| [AEG-B15](AEG-B15.md) | APK signed with the v1 scheme only | high |
| [AEG-B16](AEG-B16.md) | FileProvider shares too much | medium |
| [AEG-B17](AEG-B17.md) | Code loaded from outside the app | high |
| [AEG-C01](AEG-C01.md) | Dependency with known vulnerabilities | high |
| [AEG-C02](AEG-C02.md) | Unpinned or overridden dependencies | low |
| [AEG-C03](AEG-C03.md) | Discontinued or look-alike package | low |
| [AEG-C04](AEG-C04.md) | Code loaded from outside the app | high |
| [AEG-C05](AEG-C05.md) | Unsafe deserialization | high |
| [AEG-D01](AEG-D01.md) | Hardcoded secret in Dart code | high |
| [AEG-D02](AEG-D02.md) | Cleartext traffic in code (http://, ws://, ftp://, MQTT, gRPC) | medium |
| [AEG-D03](AEG-D03.md) | TLS certificate validation disabled | critical |
| [AEG-D04](AEG-D04.md) | Sensitive data in plain storage | medium |
| [AEG-D05](AEG-D05.md) | Weak cryptography | medium |
| [AEG-D06](AEG-D06.md) | Hardcoded encryption key or IV | high |
| [AEG-D07](AEG-D07.md) | Predictable random for security values | medium |
| [AEG-D08](AEG-D08.md) | Sensitive data written to logs | medium |
| [AEG-D09](AEG-D09.md) | Secret file bundled as an asset | high |
| [AEG-D10](AEG-D10.md) | WebView exposes native bridge or debugging | medium |
| [AEG-D11](AEG-D11.md) | SQL query built from variables (SQL injection) | high |
| [AEG-D12](AEG-D12.md) | Data pasted into WebView HTML or JavaScript | medium |
| [AEG-D13](AEG-D13.md) | Debug tools ship in the release build | medium |
| [AEG-D14](AEG-D14.md) | Security check only inside assert() | medium |
| [AEG-D15](AEG-D15.md) | Keyboard can learn sensitive input | medium |
| [AEG-D16](AEG-D16.md) | Sensitive data copied to the clipboard | medium |
| [AEG-D17](AEG-D17.md) | Sensitive data shown in notifications | low |
| [AEG-D18](AEG-D18.md) | Keychain items can leave the device | low |
| [AEG-D19](AEG-D19.md) | Deep-link data reaches a sensitive action unchecked | medium |
| [AEG-D20](AEG-D20.md) | Crypto key stored outside the Keystore or Keychain | medium |
| [AEG-I01](AEG-I01.md) | App Transport Security disabled (iOS) | high |
| [AEG-I02](AEG-I02.md) | Insecure ATS exception domain | medium |
| [AEG-I03](AEG-I03.md) | Debugging entitlement enabled (iOS) | high |
| [AEG-I04](AEG-I04.md) | Documents folder exposed (iOS) | low |
| [AEG-I05](AEG-I05.md) | IPA code signature failed verification | high |
| [AEG-I06](AEG-I06.md) | Potential secret file packaged in IPA | high |
| [AEG-I07](AEG-I07.md) | iOS executable lacks the PIE header flag | medium |
| [AEG-I08](AEG-I08.md) | iOS binary requests executable writable memory or stack | medium |
| [AEG-I09](AEG-I09.md) | Source debugging entries retained in iOS binary | low |
| [AEG-I10](AEG-I10.md) | iOS entitlement scope | medium |
| [AEG-I11](AEG-I11.md) | ATS forward secrecy exception | medium |
| [AEG-I12](AEG-I12.md) | iOS Universal Links association and URL handling | medium |
| [AEG-I13](AEG-I13.md) | Outdated C library inside the IPA | medium |
| [AEG-I14](AEG-I14.md) | iOS privacy manifest missing | low |
| [AEG-N01](AEG-N01.md) | TLS validation bypass configuration | high |
| [AEG-N02](AEG-N02.md) | Unsafe WebView settings | medium |
| [AEG-N03](AEG-N03.md) | Source cryptography review | medium |
| [AEG-N04](AEG-N04.md) | Storage and Keychain source settings | medium |
| [AEG-N05](AEG-N05.md) | Backup exclusion policy and file metadata | medium |
| [AEG-N06](AEG-N06.md) | Keychain / Keystore access and biometric binding | medium |
| [AEG-N07](AEG-N07.md) | WebView navigation and native bridge exposure | medium |
| [AEG-N08](AEG-N08.md) | Potential hardcoded secret in source | high |
| [AEG-N09](AEG-N09.md) | Sensitive value referenced in source logging | high |
| [AEG-P05](AEG-P05.md) | Firebase used without App Check | medium |
| [AEG-P06](AEG-P06.md) | App Check debug provider can reach release | high |
| [AEG-P07](AEG-P07.md) | No effective certificate pinning | medium |
| [AEG-P08](AEG-P08.md) | Biometric check is only a boolean | medium |
| [AEG-P09](AEG-P09.md) | No screenshot / recording protection | low |
| [AEG-P10](AEG-P10.md) | Release builds without --obfuscate | medium |
| [AEG-P11](AEG-P11.md) | Screen and background snapshot exposure | medium |
| [AEG-P12](AEG-P12.md) | Firebase security rules let anyone access the data | critical |
| [AEG-P13](AEG-P13.md) | Unsafe OAuth sign-in flow | high |
| [AEG-P14](AEG-P14.md) | Sensitive fields readable by accessibility services | low |
| [AEG-P15](AEG-P15.md) | Firebase security rules are broader than needed | medium |
| [AEG-R01](AEG-R01.md) | The app continues under root | high |
| [AEG-R02](AEG-R02.md) | The app continues after Frida attaches | high |
| [AEG-R03](AEG-R03.md) | The app continues with a debugger attached | medium |
| [AEG-R04](AEG-R04.md) | A re-signed copy of the app continues running | high |
| [AEG-R05](AEG-R05.md) | The app continues on jailbroken iOS | high |
| [AEG-R06](AEG-R06.md) | The iOS app continues with Frida attached | high |
| [AEG-R07](AEG-R07.md) | The iOS app continues with a debugger attached | medium |
| [AEG-R08](AEG-R08.md) | The iOS app continues with a different signing identity | high |
| [AEG-R09](AEG-R09.md) | The app accepts a swapped TLS certificate | high |
| [AEG-R10](AEG-R10.md) | Runtime sensitive data leakage scenario | high |
| [AEG-S01](AEG-S01.md) | Source analysis coverage | info |
| [AEG-T01](AEG-T01.md) | Tracker SDK inventory | info |

_Generated by `dart run tool/rule_pages.dart` from the rule in aegis and its example in `tool/rule_pages/examples.dart`. Edit those, not this page._
