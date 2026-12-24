/// The examples and notes of the rule pages in doc/rules.
///
/// Each example is audited by test/rule_pages_test.dart: `bad` must be
/// reported and `good` must pass, so a page never shows code that aegis does
/// not treat as it says. Keep secrets in examples obviously fake.
library;

import 'package:aegis/aegis.dart' show Bilingual;

import 'example.dart';

const _manifest =
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android">';

const _plist = '''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">''';

/// Rule id -> a project that the rule reports, and the same project fixed.
const examples = <String, RuleExample>{
  // Android configuration.
  'AEG-A01': RuleExample(bad: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <application
        android:label="Shop"
        android:debuggable="true">
    </application>
</manifest>
''',
  }, good: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <application android:label="Shop" android:allowBackup="false">
    </application>
</manifest>
''',
  }),
  'AEG-A02': RuleExample(bad: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <application
        android:label="Shop"
        android:allowBackup="true">
    </application>
</manifest>
''',
  }, good: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <application
        android:label="Shop"
        android:allowBackup="false">
    </application>
</manifest>
''',
  }),
  'AEG-A03': RuleExample(bad: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <application
        android:label="Shop"
        android:usesCleartextTraffic="true">
    </application>
</manifest>
''',
  }, good: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <application
        android:label="Shop"
        android:allowBackup="false"
        android:usesCleartextTraffic="false">
    </application>
</manifest>
''',
  }),
  'AEG-A04': RuleExample(bad: {
    'android/app/src/main/res/xml/network_security_config.xml': '''
<network-security-config>
    <base-config>
        <trust-anchors>
            <certificates src="system"/>
            <certificates src="user"/>
        </trust-anchors>
    </base-config>
</network-security-config>
''',
  }, good: {
    'android/app/src/main/res/xml/network_security_config.xml': '''
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system"/>
        </trust-anchors>
    </base-config>
    <debug-overrides>
        <trust-anchors>
            <certificates src="user"/>
        </trust-anchors>
    </debug-overrides>
</network-security-config>
''',
  }, shared: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <application
        android:label="Shop"
        android:networkSecurityConfig="@xml/network_security_config">
    </application>
</manifest>
''',
  }),
  'AEG-A05': RuleExample(bad: {
    'android/app/src/main/res/xml/network_security_config.xml': '''
<network-security-config>
    <domain-config>
        <domain includeSubdomains="true">api.example.com</domain>
        <pin-set expiration="2024-01-01">
            <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>
            <pin digest="SHA-256">BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=</pin>
        </pin-set>
    </domain-config>
</network-security-config>
''',
  }, good: {
    'android/app/src/main/res/xml/network_security_config.xml': '''
<network-security-config>
    <domain-config>
        <domain includeSubdomains="true">api.example.com</domain>
        <pin-set>
            <pin digest="SHA-256">CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=</pin>
            <pin digest="SHA-256">DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=</pin>
        </pin-set>
    </domain-config>
</network-security-config>
''',
  }, shared: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <application
        android:label="Shop"
        android:networkSecurityConfig="@xml/network_security_config">
    </application>
</manifest>
''',
  }),
  'AEG-A06': RuleExample(bad: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <application android:label="Shop">
        <service
            android:name=".SyncService"
            android:exported="true" />
    </application>
</manifest>
''',
  }, good: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <application android:label="Shop" android:allowBackup="false">
        <service
            android:name=".SyncService"
            android:exported="false" />
    </application>
</manifest>
''',
  }),
  'AEG-A07': RuleExample(bad: {
    'android/app/build.gradle': '''
android {
    buildTypes {
        release {
            signingConfig signingConfigs.release
            minifyEnabled false
        }
    }
}
''',
  }, good: {
    'android/app/build.gradle': '''
android {
    buildTypes {
        release {
            signingConfig signingConfigs.release
            minifyEnabled true
            shrinkResources true
        }
    }
}
''',
  }, shared: {
    'android/app/src/main/AndroidManifest.xml':
        '$_manifest\n    <application android:label="Shop" />\n</manifest>\n',
  }),
  'AEG-A08': RuleExample(bad: {
    'android/app/build.gradle.kts': '''
android {
    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("debug")
        }
    }
}
''',
  }, good: {
    'android/app/build.gradle.kts': '''
android {
    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("release")
        }
    }
}
''',
  }, shared: {
    'android/app/src/main/AndroidManifest.xml':
        '$_manifest\n    <application android:label="Shop" />\n</manifest>\n',
  }),
  'AEG-A09': RuleExample(bad: {
    'android/app/build.gradle': '''
android {
    signingConfigs {
        release {
            storeFile file("upload-keystore.jks")
            storePassword "Tr0ub4dor-and-3"
            keyAlias "upload"
        }
    }
}
''',
  }, good: {
    'android/app/build.gradle': '''
def keystoreProperties = new Properties()
keystoreProperties.load(new FileInputStream(rootProject.file("key.properties")))

android {
    signingConfigs {
        release {
            storeFile file(keystoreProperties['storeFile'])
            storePassword keystoreProperties['storePassword']
            keyAlias keystoreProperties['keyAlias']
        }
    }
}
''',
  }, shared: {
    'android/app/src/main/AndroidManifest.xml':
        '$_manifest\n    <application android:label="Shop" />\n</manifest>\n',
  }),
  'AEG-A10': RuleExample(bad: {
    'android/app/build.gradle': '''
android {
    defaultConfig {
        minSdkVersion 21
    }
}
''',
  }, good: {
    'android/app/build.gradle': '''
android {
    defaultConfig {
        minSdkVersion 24
    }
}
''',
  }, shared: {
    'android/app/src/main/AndroidManifest.xml':
        '$_manifest\n    <application android:label="Shop" />\n</manifest>\n',
  }),
  'AEG-A11': RuleExample(lineComment: false, bad: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <application android:label="Shop">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="https" android:host="*.example.com" />
            </intent-filter>
        </activity>
    </application>
</manifest>
''',
  }, good: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <application android:label="Shop" android:allowBackup="false">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter android:autoVerify="true">
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="https" android:host="shop.example.com" />
            </intent-filter>
        </activity>
    </application>
</manifest>
''',
  }),
  'AEG-A12': RuleExample(lineComment: false, bad: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <permission
        android:name="com.example.shop.ORDERS"
        android:protectionLevel="normal" />
    <application android:label="Shop" android:allowBackup="false">
        <provider
            android:name=".OrdersProvider"
            android:authorities="com.example.shop.orders"
            android:exported="true"
            android:permission="com.example.shop.ORDERS" />
    </application>
</manifest>
''',
  }, good: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <permission
        android:name="com.example.shop.ORDERS"
        android:protectionLevel="signature" />
    <application android:label="Shop" android:allowBackup="false">
        <provider
            android:name=".OrdersProvider"
            android:authorities="com.example.shop.orders"
            android:exported="true"
            android:permission="com.example.shop.ORDERS" />
    </application>
</manifest>
''',
  }),
  'AEG-A15': RuleExample(bad: {
    'android/app/src/main/kotlin/com/example/shop/Notify.kt': '''
fun openOrderIntent(context: Context): PendingIntent {
    val intent = Intent("com.example.shop.OPEN_ORDER")
    return PendingIntent.getActivity(context, 0, intent, PendingIntent.FLAG_MUTABLE)
}
''',
  }, good: {
    'android/app/src/main/kotlin/com/example/shop/Notify.kt': '''
fun openOrderIntent(context: Context): PendingIntent {
    val intent = Intent(context, MainActivity::class.java)
    return PendingIntent.getActivity(context, 0, intent, PendingIntent.FLAG_IMMUTABLE)
}
''',
  }, shared: {
    'android/app/build.gradle':
        'android {\n    defaultConfig {\n        targetSdkVersion 30\n    }\n}\n',
  }),
  'AEG-A16': RuleExample(bad: {
    'android/app/src/main/res/xml/file_paths.xml': '''
<paths>
    <root-path name="root" path="" />
</paths>
''',
  }, good: {
    'android/app/src/main/res/xml/file_paths.xml': '''
<paths>
    <cache-path name="shared" path="shared/" />
</paths>
''',
  }),
  'AEG-A17': RuleExample(bad: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <application android:label="Shop" android:allowBackup="false">
        <activity
            android:name=".MainActivity"
            android:exported="true"
            android:launchMode="singleTask"
            android:taskAffinity="com.example.shop.task">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
''',
  }, good: {
    'android/app/src/main/AndroidManifest.xml': '''
$_manifest
    <application android:label="Shop" android:allowBackup="false">
        <activity
            android:name=".MainActivity"
            android:exported="true"
            android:launchMode="singleTask">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
''',
  }),
  'AEG-I01': RuleExample(bad: {
    'ios/Runner/Info.plist': '''
$_plist
<dict>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsArbitraryLoads</key>
        <true/>
    </dict>
</dict>
</plist>
''',
  }, good: {
    'ios/Runner/Info.plist': '''
$_plist
<dict>
    <key>CFBundleName</key>
    <string>Shop</string>
</dict>
</plist>
''',
  }),
  'AEG-I02': RuleExample(bad: {
    'ios/Runner/Info.plist': '''
$_plist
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
''',
  }, good: {
    'ios/Runner/Info.plist': '''
$_plist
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
''',
  }),
  'AEG-I03': RuleExample(lineComment: false, bad: {
    'ios/Runner/Runner.entitlements': '''
$_plist
<dict>
    <key>get-task-allow</key>
    <true/>
</dict>
</plist>
''',
  }, good: {
    'ios/Runner/Runner.entitlements': '''
$_plist
<dict>
    <key>aps-environment</key>
    <string>production</string>
</dict>
</plist>
''',
  }),
  'AEG-I04': RuleExample(bad: {
    'ios/Runner/Info.plist': '''
$_plist
<dict>
    <key>UIFileSharingEnabled</key>
    <true/>
</dict>
</plist>
''',
  }, good: {
    'ios/Runner/Info.plist': '''
$_plist
<dict>
    <key>UIFileSharingEnabled</key>
    <false/>
</dict>
</plist>
''',
  }),
  'AEG-I10': RuleExample(lineComment: false, bad: {
    'ios/Runner/Runner.entitlements': '''
$_plist
<dict>
    <key>com.apple.developer.associated-domains</key>
    <array>
        <string>applinks:shop.example.com?mode=developer</string>
    </array>
</dict>
</plist>
''',
  }, good: {
    'ios/Runner/Runner.entitlements': '''
$_plist
<dict>
    <key>com.apple.developer.associated-domains</key>
    <array>
        <string>applinks:shop.example.com</string>
    </array>
</dict>
</plist>
''',
  }),
  'AEG-I11': RuleExample(lineComment: false, bad: {
    'ios/Runner/Info.plist': '''
$_plist
<dict>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSExceptionDomains</key>
        <dict>
            <key>legacy.example.com</key>
            <dict>
                <key>NSExceptionRequiresForwardSecrecy</key>
                <false/>
            </dict>
        </dict>
    </dict>
</dict>
</plist>
''',
  }, good: {
    'ios/Runner/Info.plist': '''
$_plist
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
''',
  }),
  'AEG-I14': RuleExample(bad: {
    'ios/Runner/AppDelegate.swift': '''
let onboarded = UserDefaults.standard.bool(forKey: "onboarded")
''',
  }, good: {
    'ios/Runner/AppDelegate.swift': '''
let onboarded = UserDefaults.standard.bool(forKey: "onboarded")
''',
    'ios/Runner/PrivacyInfo.xcprivacy': '''
$_plist
<dict>
    <key>NSPrivacyAccessedAPITypes</key>
    <array>
        <dict>
            <key>NSPrivacyAccessedAPIType</key>
            <string>NSPrivacyAccessedAPICategoryUserDefaults</string>
            <key>NSPrivacyAccessedAPITypeReasons</key>
            <array>
                <string>CA92.1</string>
            </array>
        </dict>
    </array>
</dict>
</plist>
''',
  }, shared: {
    'ios/Runner/Info.plist': '$_plist\n<dict/>\n</plist>\n',
  }),

  // Dart code.
  'AEG-D01': RuleExample(bad: {
    'lib/api.dart': r'''
const apiSecret = 'q8Zr2LwX9vT4mN7pK1sB';
''',
  }, good: {
    'lib/api.dart': r'''
// The key stays on your server. The app gets a short-lived token from it.
Future<String> fetchToken(Session session) => session.post('/token');
''',
  }),
  'AEG-D02': RuleExample(bad: {
    'lib/api.dart': r'''
const baseUrl = 'http://api.example.com/v1';
''',
  }, good: {
    'lib/api.dart': r'''
const baseUrl = 'https://api.example.com/v1';
''',
  }),
  'AEG-D03': RuleExample(bad: {
    'lib/api.dart': r'''
import 'dart:io';

HttpClient createClient() => HttpClient()
  ..badCertificateCallback = (cert, host, port) => true;
''',
  }, good: {
    'lib/api.dart': r'''
import 'dart:io';

HttpClient createClient() => HttpClient();
''',
  }),
  'AEG-D04': RuleExample(bad: {
    'lib/session.dart': r'''
import 'package:shared_preferences/shared_preferences.dart';

Future<void> saveToken(String token) async {
  final prefs = await SharedPreferences.getInstance();
  await prefs.setString('auth_token', token);
}
''',
  }, good: {
    'lib/session.dart': r'''
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

Future<void> saveToken(String token) async {
  const storage = FlutterSecureStorage();
  await storage.write(key: 'auth_token', value: token);
}
''',
  }),
  'AEG-D05': RuleExample(bad: {
    'lib/sign.dart': r'''
import 'dart:convert';
import 'package:crypto/crypto.dart';

String digest(String payload) => md5.convert(utf8.encode(payload)).toString();
''',
  }, good: {
    'lib/sign.dart': r'''
import 'dart:convert';
import 'package:crypto/crypto.dart';

String digest(String payload) =>
    sha256.convert(utf8.encode(payload)).toString();
''',
  }),
  'AEG-D06': RuleExample(bad: {
    'lib/vault.dart': r'''
import 'package:encrypt/encrypt.dart';

final key = Key.fromUtf8('my32lengthsupersecretnooneknows1');
''',
  }, good: {
    'lib/vault.dart': r'''
import 'package:encrypt/encrypt.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

Future<Key> loadKey() async {
  const secureStorage = FlutterSecureStorage();
  var saved = await secureStorage.read(key: 'vault_key');
  if (saved == null) {
    saved = Key.fromSecureRandom(32).base64;
    await secureStorage.write(key: 'vault_key', value: saved);
  }
  return Key.fromBase64(saved);
}
''',
  }),
  'AEG-D07': RuleExample(bad: {
    'lib/otp.dart': r'''
import 'dart:math';

String newOtp() => Random().nextInt(999999).toString().padLeft(6, '0');
''',
  }, good: {
    'lib/otp.dart': r'''
import 'dart:math';

String newOtp() => Random.secure().nextInt(999999).toString().padLeft(6, '0');
''',
  }),
  'AEG-D08': RuleExample(bad: {
    'lib/login.dart': r'''
void onLogin(String token) {
  print('login ok, token=$token');
}
''',
  }, good: {
    'lib/login.dart': r'''
import 'package:flutter/foundation.dart';

void onLogin(String token) {
  if (kDebugMode) debugPrint('login ok');
}
''',
  }),
  'AEG-D09': RuleExample(lineComment: false, bad: {
    'pubspec.yaml': '''
name: app
dependencies:
  flutter:
    sdk: flutter
flutter:
  assets:
    - .env
''',
    '.env': 'API_URL=https://api.example.com\n',
  }, good: {
    'pubspec.yaml': '''
name: app
dependencies:
  flutter:
    sdk: flutter
flutter:
  assets:
    - assets/images/
''',
  }),
  'AEG-D10': RuleExample(bad: {
    'lib/web.dart': r'''
import 'package:webview_flutter/webview_flutter.dart';

WebViewController help() => WebViewController()
  ..setJavaScriptMode(JavaScriptMode.unrestricted)
  ..addJavaScriptChannel('App', onMessageReceived: (m) => handle(m.message))
  ..loadRequest(Uri.parse('https://help.example.com'));
''',
  }, good: {
    'lib/web.dart': r'''
import 'package:webview_flutter/webview_flutter.dart';

WebViewController help() => WebViewController()
  ..setJavaScriptMode(JavaScriptMode.unrestricted)
  ..setNavigationDelegate(NavigationDelegate(
    onNavigationRequest: (r) => r.url.startsWith('https://help.example.com/')
        ? NavigationDecision.navigate
        : NavigationDecision.prevent,
  ))
  ..addJavaScriptChannel('App', onMessageReceived: (m) => handle(m.message))
  ..loadRequest(Uri.parse('https://help.example.com'));
''',
  }),
  'AEG-D11': RuleExample(bad: {
    'lib/users.dart': r'''
Future<List<Map>> findUser(Database db, String name) =>
    db.rawQuery("SELECT * FROM users WHERE name = '$name'");
''',
  }, good: {
    'lib/users.dart': r'''
Future<List<Map>> findUser(Database db, String name) =>
    db.rawQuery('SELECT * FROM users WHERE name = ?', [name]);
''',
  }),
  'AEG-D12': RuleExample(bad: {
    'lib/greet.dart': r'''
Future<void> greet(WebViewController web, String name) =>
    web.runJavaScript('showGreeting("$name")');
''',
  }, good: {
    'lib/greet.dart': r'''
import 'dart:convert';

Future<void> greet(WebViewController web, String name) =>
    web.runJavaScript('showGreeting(${jsonEncode(name)})');
''',
  }),
  'AEG-D13': RuleExample(bad: {
    'lib/main.dart': r'''
import 'package:alice/alice.dart';

final alice = Alice();
''',
  }, good: {
    'lib/main.dart': r'''
import 'package:flutter/foundation.dart';
import 'package:alice/alice.dart';

final alice = kDebugMode ? Alice() : null;
''',
  }, shared: {
    'pubspec.yaml': '''
name: app
dependencies:
  flutter:
    sdk: flutter
  alice: ^1.0.0
''',
  }),
  'AEG-D14': RuleExample(bad: {
    'lib/transfer.dart': r'''
Future<void> transfer(Session session, int amount) async {
  assert(session.hasPermission('transfer'));
  await session.send(amount);
}
''',
  }, good: {
    'lib/transfer.dart': r'''
Future<void> transfer(Session session, int amount) async {
  if (!session.hasPermission('transfer')) throw StateError('not allowed');
  await session.send(amount);
}
''',
  }),
  'AEG-D15': RuleExample(bad: {
    'lib/pay.dart': r'''
final card = TextField(
  decoration: InputDecoration(labelText: 'Card number'),
);
''',
  }, good: {
    'lib/pay.dart': r'''
final card = TextField(
  enableSuggestions: false,
  autocorrect: false,
  decoration: InputDecoration(labelText: 'Card number'),
);
''',
  }),
  'AEG-D16': RuleExample(bad: {
    'lib/share.dart': r'''
Future<void> copyToken(Session session) =>
    Clipboard.setData(ClipboardData(text: session.accessToken));
''',
  }, good: {
    'lib/share.dart': r'''
Future<void> copyOrderId(Order order) =>
    Clipboard.setData(ClipboardData(text: order.id));
''',
  }),
  'AEG-D18': RuleExample(bad: {
    'lib/storage.dart': r'''
const storage = FlutterSecureStorage(
  iOptions: IOSOptions(synchronizable: true),
);
''',
  }, good: {
    'lib/storage.dart': r'''
const storage = FlutterSecureStorage(
  iOptions: IOSOptions(
    accessibility: KeychainAccessibility.first_unlock_this_device,
  ),
);
''',
  }, shared: {
    'pubspec.yaml': '''
name: app
dependencies:
  flutter:
    sdk: flutter
  flutter_secure_storage: ^9.0.0
''',
  }),
  'AEG-D19': RuleExample(bad: {
    'lib/links.dart': r'''
void listen(AppLinks links) {
  links.uriLinkStream.listen((uri) {
    final next = uri.queryParameters['next'];
    if (next != null) launchUrl(Uri.parse(next));
  });
}
''',
  }, good: {
    'lib/links.dart': r'''
void listen(AppLinks links) {
  links.uriLinkStream.listen((uri) {
    final next = Uri.tryParse(uri.queryParameters['next'] ?? '');
    if (next == null || next.host != 'shop.example.com') return;
    launchUrl(next);
  });
}
''',
  }),
  'AEG-D20': RuleExample(bad: {
    'lib/keys.dart': r'''
Future<void> createKey(SharedPreferences prefs) async {
  final key = Key.fromSecureRandom(32);
  await prefs.setString('db_key', key.base64);
}
''',
  }, good: {
    'lib/keys.dart': r'''
Future<void> createKey(FlutterSecureStorage secureStorage) async {
  final key = Key.fromSecureRandom(32);
  await secureStorage.write(key: 'db_key', value: key.base64);
}
''',
  }),

  // Dependencies.
  'AEG-C02': RuleExample(lineComment: false, bad: {
    'pubspec.yaml': '''
name: app
dependencies:
  flutter:
    sdk: flutter
  my_fork:
    git:
      url: https://github.com/example/my_fork.git
''',
  }, good: {
    'pubspec.yaml': '''
name: app
dependencies:
  flutter:
    sdk: flutter
  my_fork:
    git:
      url: https://github.com/example/my_fork.git
      ref: 6f1c2b9d0e4a8f3c7b5d1e9a2c4f6b8d0e1a3c5f
''',
  }),
  'AEG-C03': RuleExample(lineComment: false, bad: {
    'pubspec.yaml': '''
name: app
dependencies:
  flutter:
    sdk: flutter
  shared_preference: ^2.2.0
''',
  }, good: {
    'pubspec.yaml': '''
name: app
dependencies:
  flutter:
    sdk: flutter
  shared_preferences: ^2.2.0
''',
  }),
  'AEG-C04': RuleExample(bad: {
    'android/app/src/main/kotlin/com/example/shop/Plugins.kt': '''
fun loadPlugin(context: Context): Class<*> {
    val dex = File(context.getExternalFilesDir(null), "plugin.dex")
    val loader = DexClassLoader(dex.path, context.codeCacheDir.path, null, context.classLoader)
    return loader.loadClass("com.example.Plugin")
}
''',
  }, good: {
    'android/app/src/main/kotlin/com/example/shop/Plugins.kt': '''
fun loadPlugin(): Class<*> = Class.forName("com.example.shop.Plugin")
''',
  }),
  'AEG-C05': RuleExample(bad: {
    'android/app/src/main/kotlin/com/example/shop/Share.kt': '''
fun readUser(intent: Intent): Any? {
    val bytes = Base64.getDecoder().decode(intent.getStringExtra("user"))
    return ObjectInputStream(ByteArrayInputStream(bytes)).readObject()
}
''',
  }, good: {
    'android/app/src/main/kotlin/com/example/shop/Share.kt': '''
fun readUser(intent: Intent): User? =
    intent.getStringExtra("user")?.let { Json.decodeFromString<User>(it) }
''',
  }),

  // Protections and backends.
  'AEG-P05': RuleExample(lineComment: false, bad: {
    'pubspec.yaml': '''
name: app
dependencies:
  flutter:
    sdk: flutter
  firebase_core: ^3.0.0
  cloud_firestore: ^5.0.0
''',
  }, good: {
    'pubspec.yaml': '''
name: app
dependencies:
  flutter:
    sdk: flutter
  firebase_core: ^3.0.0
  cloud_firestore: ^5.0.0
  firebase_app_check: ^0.3.0
''',
  }),
  'AEG-P06': RuleExample(bad: {
    'lib/main.dart': r'''
Future<void> startAppCheck() => FirebaseAppCheck.instance.activate(
      androidProvider: AndroidProvider.debug,
    );
''',
  }, good: {
    'lib/main.dart': r'''
import 'package:flutter/foundation.dart';

Future<void> startAppCheck() => FirebaseAppCheck.instance.activate(
      androidProvider:
          kDebugMode ? AndroidProvider.debug : AndroidProvider.playIntegrity,
    );
''',
  }, shared: {
    'pubspec.yaml': '''
name: app
dependencies:
  flutter:
    sdk: flutter
  firebase_core: ^3.0.0
  firebase_app_check: ^0.3.0
''',
  }),
  'AEG-P07': RuleExample(lineComment: false, bad: {
    'lib/api.dart': r'''
import 'dart:io';

HttpClient createClient() => HttpClient();
''',
  }, good: {
    'lib/api.dart': r'''
import 'dart:io';

HttpClient createClient(List<int> serverCertificate) {
  final context = SecurityContext()
    ..setTrustedCertificatesBytes(serverCertificate);
  return HttpClient(context: context);
}
''',
  }),
  'AEG-P08': RuleExample(bad: {
    'lib/unlock.dart': r'''
import 'package:local_auth/local_auth.dart';

Future<bool> unlock() =>
    LocalAuthentication().authenticate(localizedReason: 'Unlock');
''',
  }, good: {
    'lib/unlock.dart': r'''
import 'package:biometric_storage/biometric_storage.dart';
import 'package:local_auth/local_auth.dart';

// The token is stored behind a biometric key: no fingerprint, no token.
Future<String?> unlock() async {
  final ok = await LocalAuthentication().authenticate(
    localizedReason: 'Unlock',
    options: const AuthenticationOptions(biometricOnly: true),
  );
  if (!ok) return null;
  final storage = await BiometricStorage().getStorage('session');
  return storage.read();
}
''',
  }, shared: {
    'pubspec.yaml': '''
name: app
dependencies:
  flutter:
    sdk: flutter
  local_auth: ^2.2.0
  biometric_storage: ^5.0.0
''',
  }),
  'AEG-P09': RuleExample(lineComment: false, bad: {
    'lib/main.dart': r'''
void main() => runApp(const ShopApp());
''',
  }, good: {
    'lib/main.dart': r'''
import 'package:screen_protector/screen_protector.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await ScreenProtector.preventScreenshotOn();
  runApp(const ShopApp());
}
''',
    'pubspec.yaml': '''
name: app
dependencies:
  flutter:
    sdk: flutter
  screen_protector: ^1.4.0
''',
  }),
  'AEG-P10': RuleExample(bad: {
    '.github/workflows/release.yml': '''
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: flutter build appbundle --release
''',
  }, good: {
    '.github/workflows/release.yml': '''
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: flutter build appbundle --release --obfuscate --split-debug-info=build/symbols
''',
  }, shared: {
    'lib/main.dart': 'void main() {}\n',
  }),
  'AEG-P12': RuleExample(bad: {
    'firestore.rules': '''
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if true;
    }
  }
}
''',
  }, good: {
    'firestore.rules': '''
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{uid} {
      allow read, write: if request.auth != null && request.auth.uid == uid;
    }
  }
}
''',
  }),
  'AEG-P13': RuleExample(bad: {
    'lib/auth.dart': r'''
const signInUrl =
    'https://id.example.com/authorize?response_type=token&client_id=shop';
''',
  }, good: {
    'lib/auth.dart': r'''
String signInUrl(String challenge) =>
    'https://id.example.com/authorize?response_type=code&client_id=shop'
    '&code_challenge=$challenge&code_challenge_method=S256';
''',
  }),
  'AEG-P15': RuleExample(bad: {
    'firestore.rules': '''
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /feedback/{id} {
      allow create;
    }
  }
}
''',
  }, good: {
    'firestore.rules': '''
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /feedback/{id} {
      allow create: if request.auth != null;
    }
  }
}
''',
  }),

  // Native source.
  'AEG-N01': RuleExample(bad: {
    'android/app/src/main/kotlin/com/example/shop/Net.kt': '''
fun client(): OkHttpClient = OkHttpClient.Builder()
    .hostnameVerifier(HostnameVerifier { _, _ -> true })
    .build()
''',
  }, good: {
    'android/app/src/main/kotlin/com/example/shop/Net.kt': '''
fun client(): OkHttpClient = OkHttpClient.Builder().build()
''',
  }),
  'AEG-N02': RuleExample(bad: {
    'android/app/src/main/kotlin/com/example/shop/Help.kt': '''
fun setUp(web: WebView) {
    web.settings.allowUniversalAccessFromFileURLs = true
}
''',
  }, good: {
    'android/app/src/main/kotlin/com/example/shop/Help.kt': '''
fun setUp(web: WebView) {
    web.settings.allowUniversalAccessFromFileURLs = false
}
''',
  }),
  'AEG-N03': RuleExample(bad: {
    'android/app/src/main/kotlin/com/example/shop/Crypto.kt': '''
fun cipher(): Cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
''',
  }, good: {
    'android/app/src/main/kotlin/com/example/shop/Crypto.kt': '''
fun cipher(): Cipher = Cipher.getInstance("AES/GCM/NoPadding")
''',
  }),
  'AEG-N04': RuleExample(bad: {
    'ios/Runner/Keychain.swift': '''
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrAccessible as String: kSecAttrAccessibleAlways,
]
''',
  }, good: {
    'ios/Runner/Keychain.swift': '''
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
]
''',
  }),
  'AEG-N08': RuleExample(bad: {
    'android/app/src/main/kotlin/com/example/shop/Api.kt': '''
object Api {
    const val apiSecret = "q8Zr2LwX9vT4mN7pK1sB"
}
''',
  }, good: {
    'android/app/src/main/kotlin/com/example/shop/Api.kt': '''
object Api {
    // The key stays on your server. The app asks it for a short-lived token.
    fun token(session: Session) = session.post("/token")
}
''',
  }),
  'AEG-N09': RuleExample(bad: {
    'android/app/src/main/kotlin/com/example/shop/Login.kt': '''
fun onLogin(token: String) {
    Log.d("Login", "token=\$token")
}
''',
  }, good: {
    'android/app/src/main/kotlin/com/example/shop/Login.kt': '''
fun onLogin(token: String) {
    if (BuildConfig.DEBUG) Log.d("Login", "login ok")
}
''',
  }),
};

const _rasp = Bilingual(
    'Not from the code: the probe of `aegis run --mode apk` (or `aab`) '
        'installs the APK on an emulator, applies the condition and watches '
        'whether the app keeps running. A RASP package in the code counts for '
        'nothing until the app reacts.',
    'مش من الكود: الـ probe بتاع `aegis run --mode apk` (أو `aab`) بيثبّت '
        'الـ APK على emulator، ويعمل الحالة دي، ويشوف التطبيق كمّل ولا وقف. '
        'وجود باكيدج RASP في الكود مش بيتحسب غير لما التطبيق يرد فعلاً.');

const _raspIos = Bilingual(
    'Not from the code: the probe of `aegis run --mode ipa` runs the IPA on '
        'the chosen iPhone, iPad or Simulator, applies the condition and '
        'watches whether the app keeps running.',
    'مش من الكود: الـ probe بتاع `aegis run --mode ipa` بيشغّل الـ IPA على '
        'الـ iPhone أو الـ iPad أو الـ Simulator اللي اخترته، ويعمل الحالة دي، '
        'ويشوف التطبيق كمّل ولا وقف.');

const _apk = Bilingual(
    'From the built APK or AAB (`aegis --apk app.apk`, or `aegis run --mode '
        'apk`): aegis reads what really ships, after Gradle and Flutter have '
        'merged everything.',
    'من الـ APK أو الـ AAB بعد البناء (`aegis --apk app.apk` أو `aegis run '
        '--mode apk`): aegis بيقرا اللي هيتنزل فعلاً، بعد ما Gradle وFlutter '
        'دمجوا كل حاجة.');

const _ipa = Bilingual(
    'From the built IPA (`aegis --ipa app.ipa`, or `aegis run --mode ipa`): '
        'aegis reads the app bundle and its binaries as they ship.',
    'من الـ IPA بعد البناء (`aegis --ipa app.ipa` أو `aegis run --mode ipa`): '
        'aegis بيقرا الـ bundle والـ binaries زي ما هيتنزلوا.');

const _review = Bilingual(
    'This rule lists what it found for a person to review, with the file and '
        'line, and never fails or passes on its own: the code alone cannot '
        'tell whether the app is protected. The probe adds what it observes '
        'when it runs.',
    'القاعدة دي بتعرض اللي لقيته علشان حد يراجعه، بالملف والسطر، ومابتفشلش '
        'ولا بتعدّي لوحدها: الكود لوحده مش كفاية يقول التطبيق محمي ولا لأ. '
        'والـ probe بيضيف اللي بيشوفه لما يشتغل.');

/// Rule id -> how aegis finds a problem it has no code example for.
const notes = <String, RuleNote>{
  'AEG-A13': RuleNote(
      Bilingual(
          'With a release APK and a network connection, aegis downloads '
              '`https://<host>/.well-known/assetlinks.json` for each verified link '
              'host in the manifest and checks that it names the package and the '
              'SHA-256 of the signing certificate. Offline, or without an APK, it '
              'lists the hosts for review.',
          'مع APK release ونت، aegis بينزّل '
              '`https://<host>/.well-known/assetlinks.json` لكل host في لينكات '
              'الـ manifest، ويتأكد إن فيه اسم الباكيدج والـ SHA-256 بتاع شهادة '
              'التوقيع. من غير نت أو من غير APK بيعرض الـ hosts للمراجعة.'),
      seeAlso: 'AEG-A11'),
  'AEG-A14': RuleNote(_review),
  'AEG-B01': RuleNote(_apk),
  'AEG-B02': RuleNote(_apk, seeAlso: 'AEG-A01'),
  'AEG-B03': RuleNote(_apk, seeAlso: 'AEG-A03'),
  'AEG-B04': RuleNote(_apk, seeAlso: 'AEG-A06'),
  'AEG-B05': RuleNote(_apk),
  'AEG-B06': RuleNote(_apk, seeAlso: 'AEG-D01'),
  'AEG-B07': RuleNote(_apk, seeAlso: 'AEG-P10'),
  'AEG-B08': RuleNote(_apk, seeAlso: 'AEG-D09'),
  'AEG-B09': RuleNote(_apk, seeAlso: 'AEG-A08'),
  'AEG-B11': RuleNote(_apk, seeAlso: 'AEG-A10'),
  'AEG-B12': RuleNote(_apk),
  'AEG-B13': RuleNote(_apk, seeAlso: 'AEG-D13'),
  'AEG-B14': RuleNote(_apk),
  'AEG-B15': RuleNote(_apk),
  'AEG-B16': RuleNote(_apk, seeAlso: 'AEG-A16'),
  'AEG-B17': RuleNote(_apk, seeAlso: 'AEG-C04'),
  'AEG-C01': RuleNote(Bilingual(
      'aegis sends the name and locked version of each package in '
          'pubspec.lock to the OSV database (osv.dev) and reports the ones '
          'with a published advisory. Private packages are never sent, and '
          '`--offline` skips the check.',
      'aegis بيبعت اسم كل باكيدج ونسخته المقفولة في pubspec.lock لقاعدة '
          'بيانات OSV ‏(osv.dev)، ويبلّغ عن اللي ليها ثغرة منشورة. الباكيدجات '
          'الخاصة عمرها ما بتتبعت، و`--offline` بيلغي الفحص ده.')),
  'AEG-D17': RuleNote(Bilingual(
      'This rule lists the notifications whose text holds a code, an amount '
          'or a token, with the file and line, for a person to review. It '
          'never fails on its own: aegis cannot tell how the notification is '
          'shown.',
      'القاعدة دي بتعرض الإشعارات اللي نصها فيه كود أو مبلغ أو token، '
          'بالملف والسطر، علشان حد يراجعها. ومابتفشلش لوحدها: aegis مش قادر '
          'يعرف الإشعار هيظهر إزاي.')),
  'AEG-I05': RuleNote(_ipa),
  'AEG-I06': RuleNote(_ipa, seeAlso: 'AEG-D09'),
  'AEG-I07': RuleNote(_ipa),
  'AEG-I08': RuleNote(_ipa),
  'AEG-I09': RuleNote(_ipa),
  'AEG-I12': RuleNote(Bilingual(
      'With an IPA and a network connection, aegis downloads the '
          'apple-app-site-association file of each associated domain and '
          'checks that it names the app. Otherwise it lists the domains for '
          'review.',
      'مع IPA ونت، aegis بينزّل ملف apple-app-site-association لكل domain '
          'مربوط بالتطبيق، ويتأكد إن التطبيق مذكور فيه. غير كده بيعرض الـ '
          'domains للمراجعة.')),
  'AEG-I13': RuleNote(_ipa),
  'AEG-N05': RuleNote(_review),
  'AEG-N06': RuleNote(_review),
  'AEG-N07': RuleNote(_review),
  'AEG-P11': RuleNote(_review),
  'AEG-P14': RuleNote(Bilingual(
      'This rule lists card and identity fields that accessibility services '
          'can read, with the file and line, for a person to review. It never '
          'fails on its own: accessibility must keep working.',
      'القاعدة دي بتعرض حقول الكروت والهوية اللي خدمات الـ accessibility '
          'تقدر تقراها، بالملف والسطر، علشان حد يراجعها. ومابتفشلش لوحدها: '
          'الـ accessibility لازم تفضل شغالة.')),
  'AEG-R01': RuleNote(_rasp),
  'AEG-R02': RuleNote(_rasp),
  'AEG-R03': RuleNote(_rasp),
  'AEG-R04': RuleNote(_rasp),
  'AEG-R05': RuleNote(_raspIos),
  'AEG-R06': RuleNote(_raspIos),
  'AEG-R07': RuleNote(_raspIos),
  'AEG-R08': RuleNote(_raspIos),
  'AEG-R09': RuleNote(Bilingual(
      '`aegis run` opens the app on the rooted Android emulator, or on the iOS '
          'Simulator with `--mode ipa`, and swaps the certificate of each '
          'server it calls. Pinning is tested for the hosts in '
          '`network_test: pinned_hosts`. See '
          '[the network test](../network-test.md). On a physical iPhone, only '
          'with `aegis run --runtime-scenario`: see '
          '[the runtime scenario](../runtime-security.md).',
      '`aegis run` بيفتح التطبيق على الـ Android emulator اللي عليه root، أو '
          'على الـ iOS Simulator مع `--mode ipa`، ويبدّل شهادة كل سيرفر '
          'بيكلّمه. الـ pinning بيتفحص للسيرفرات اللي في '
          '`network_test: pinned_hosts`. التفاصيل في '
          '[the network test](../../network-test.md). على iPhone حقيقي، '
          'مع `aegis run --runtime-scenario` بس: '
          '[the runtime scenario](../../runtime-security.md).')),
  'AEG-R10': RuleNote(Bilingual(
      'Only with `aegis run --runtime-scenario`: the scenario types test '
          'secrets that you choose into the app, and aegis then looks for them '
          'in the logs, the clipboard and the app storage. See '
          '[the runtime scenario](../runtime-security.md).',
      'مع `aegis run --runtime-scenario` بس: السيناريو بيكتب في التطبيق '
          'أسرار تجريبية انت بتختارها، وبعدها aegis بيدوّر عليها في الـ logs '
          'والـ clipboard وتخزين التطبيق. التفاصيل في '
          '[the runtime scenario](../../runtime-security.md).')),
  'AEG-S01': RuleNote(Bilingual(
      'Information only: the files and languages aegis read, and what it '
          'could not read. It never fails.',
      'معلومات بس: الملفات واللغات اللي aegis قراها، واللي مقدرش يقراه. '
          'ومابتفشلش أبداً.')),
  'AEG-T01': RuleNote(Bilingual(
      'Information only: the analytics and advertising SDKs found in the '
          'dependencies, the source or the built app. A listed SDK is not a '
          'privacy problem by itself; it is a list to check against your '
          'privacy disclosures.',
      'معلومات بس: الـ SDKs بتاعة الـ analytics والإعلانات اللي لقاها في '
          'الـ dependencies أو الكود أو التطبيق بعد البناء. وجود SDK في '
          'القايمة مش مشكلة خصوصية لوحده؛ دي قايمة تراجعها على إفصاحات '
          'الخصوصية بتاعتك.')),
};

/// Rules that were removed. Their pages stay: older reports link to them.
const retired = <RetiredRule>[];
