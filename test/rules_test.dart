import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

/// Writes [files] into a temporary project and audits it offline.
Future<AuditReport> audit(Map<String, String> files,
    {String profile = 'l2+r'}) async {
  final dir = Directory.systemTemp.createTempSync('aegis_test_');
  addTearDown(() => dir.deleteSync(recursive: true));
  final all = {
    'pubspec.yaml': 'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n',
    ...files,
  };
  all.forEach((path, content) {
    final f = File(p.join(dir.path, path));
    f.parent.createSync(recursive: true);
    f.writeAsStringSync(content);
  });
  return runAudit(dir.path,
      config: AegisConfig(profile: ProfileSet.tryParse(profile)!),
      offline: true);
}

Set<String> failedIds(AuditReport r) => r.failed.map((x) => x.meta.id).toSet();

RuleResult result(AuditReport r, String id) =>
    r.results.firstWhere((x) => x.meta.id == id);

const manifestHeader =
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android">';

void main() {
  group('Android', () {
    test('Gradle findings point at the setting itself', () async {
      const gradle = '''
/*
 * Signing: see the wiki.
 */
// minSdkVersion 19
android {
  defaultConfig {
    minSdkVersion 21 // was 19
  }
  signingConfigs {
    release {
      // storePassword "changeit"
      storePassword "swordfish-9"
    }
  }
  buildTypes {
    debug {
      debuggable true
      minifyEnabled false
      signingConfig signingConfigs.debug
    }
    release {
      // minifyEnabled false
      debuggable true
      minifyEnabled false
      signingConfig signingConfigs.debug
    }
  }
}
''';
      final r = await audit({
        'android/app/src/main/AndroidManifest.xml':
            '$manifestHeader<application/></manifest>',
        'android/app/build.gradle': gradle,
      });
      List<String> lines(String id) => [
            for (final f in result(r, id).findings)
              if (f.line != null)
                '${f.line} ${gradle.split('\n')[f.line! - 1].trim()}'
          ];
      expect(lines('AEG-A10'), ['7 minSdkVersion 21 // was 19']);
      expect(lines('AEG-A09'), ['12 storePassword "swordfish-9"']);
      expect(lines('AEG-A01'), ['23 debuggable true']);
      expect(lines('AEG-A07'), ['24 minifyEnabled false']);
      expect(lines('AEG-A08'), ['25 signingConfig signingConfigs.debug']);
    });

    test('manifest findings point at the element itself', () async {
      const manifest = '''
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <!-- android:allowBackup="false" android:debuggable .Open
       <application usesCleartextTraffic -->
  <application
      android:label=" android:debuggable=no"
      android:allowBackup="true"
      android:debuggable="true"
      android:usesCleartextTraffic="true">
    <activity android:name=".OpenSettings" android:exported="false"/>
    <activity
        android:name=".Open"
        android:exported="true"
        android:taskAffinity="other"
        android:launchMode="singleTask"/>
  </application>
</manifest>
''';
      final r = await audit({
        'android/app/src/main/AndroidManifest.xml': manifest,
        'android/app/build.gradle': '''
android { defaultConfig {
  // minSdkVersion 30
  minSdkVersion 24
} }
''',
      });
      int? line(String id) => result(r, id).findings.single.line;
      expect(line('AEG-A02'), 6);
      expect(line('AEG-A01'), 7);
      expect(line('AEG-A03'), 8);
      expect(line('AEG-A06'), 11);
      // minSdk 30 in a comment does not protect from task hijacking.
      expect(line('AEG-A17'), 11);
    });

    test('a commented-out debuggable in the release manifest', () async {
      Future<RuleResult> a01(String release) async => result(
          await audit({
            'android/app/src/main/AndroidManifest.xml':
                '$manifestHeader<application/></manifest>',
            'android/app/src/release/AndroidManifest.xml': release,
          }),
          'AEG-A01');
      expect(
          (await a01('$manifestHeader<application>\n'
                  '<!-- android:debuggable="true" -->\n'
                  '</application></manifest>'))
              .status,
          RuleStatus.passed);
      final failed = await a01('$manifestHeader\n'
          "<application\n  android:debuggable='true'/></manifest>");
      expect(failed.findings.single.line, 3);
      expect((await a01('<manifest')).status, RuleStatus.incomplete);
    });

    test('targetSdk in a comment is not read', () async {
      Future<RuleStatus> a15(String gradle) async => result(
              await audit({
                'android/app/src/main/AndroidManifest.xml':
                    '$manifestHeader<application/></manifest>',
                'android/app/build.gradle': gradle,
                'android/app/src/main/kotlin/A.kt': '''
fun f(c: Context, i: Intent) {
  val p = PendingIntent.getActivity(c, 0, i, 0)
}
''',
              }),
              'AEG-A15')
          .status;
      expect(await a15('// targetSdkVersion 29\ntargetSdkVersion 35\n'),
          RuleStatus.passed);
      expect(await a15('targetSdkVersion 29\n'), RuleStatus.failed);
    });

    test('network config findings point at their own element', () async {
      final r = await audit({
        'android/app/src/main/AndroidManifest.xml': '$manifestHeader'
            '<application android:networkSecurityConfig="@xml/net"/></manifest>',
        'android/app/src/main/res/xml/net.xml': '''
<network-security-config>
  <!-- cleartextTrafficPermitted="true" 2020-01-01 -->
  <debug-overrides><trust-anchors>
    <certificates src="user"/>
  </trust-anchors></debug-overrides>
  <base-config cleartextTrafficPermitted='true'>
    <trust-anchors>
      <certificates src="user"/>
    </trust-anchors>
  </base-config>
  <domain-config cleartextTrafficPermitted="true">
    <domain>example.org</domain>
    <pin-set expiration="2020-01-01"/>
  </domain-config>
</network-security-config>
''',
      });
      expect([for (final f in result(r, 'AEG-A04').findings) f.line],
          unorderedEquals([6, 8, 11]));
      expect(result(r, 'AEG-A05').findings.single.line, 13);
    });

    test('Info.plist findings point at the key itself', () async {
      final r = await audit({
        'ios/Runner/Info.plist': '''
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<!-- <key>UIFileSharingEnabled</key> <key>NSAllowsArbitraryLoads</key> -->
<key>Site</key><string>old.example.org</string>
<key>NSAppTransportSecurity</key><dict>
  <key>NSAllowsArbitraryLoadsInWebContent</key><true/>
  <key>NSAllowsArbitraryLoads</key><true/>
  <key>NSExceptionDomains</key><dict>
    <key>old.example.org</key><dict>
      <key>NSExceptionAllowsInsecureHTTPLoads</key><true/>
    </dict>
  </dict>
</dict>
<key>UIFileSharingEnabled</key><true/>
</dict></plist>
''',
      });
      expect([for (final f in result(r, 'AEG-I01').findings) f.line], [7, 6]);
      expect(result(r, 'AEG-I02').findings.single.line, 9);
      expect(result(r, 'AEG-I04').findings.single.line, 14);
    });

    test('debuggable, backup and cleartext', () async {
      final r = await audit({
        'android/app/src/main/AndroidManifest.xml': '''
$manifestHeader
  <application android:debuggable="true" android:usesCleartextTraffic="true">
  </application>
</manifest>''',
      });
      expect(failedIds(r), containsAll(['AEG-A01', 'AEG-A02', 'AEG-A03']));
      expect(result(r, 'AEG-A01').findings.single.line, 2);
    });

    test('a hardened manifest passes', () async {
      final r = await audit({
        'android/app/src/main/AndroidManifest.xml': '''
$manifestHeader
  <application android:allowBackup="false">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
  </application>
</manifest>''',
      });
      for (final id in ['AEG-A01', 'AEG-A02', 'AEG-A03', 'AEG-A06']) {
        expect(result(r, id).status, RuleStatus.passed, reason: id);
      }
    });

    test('release signed with the debug key (Kotlin DSL template)', () async {
      final r = await audit({
        'android/app/build.gradle.kts': '''
android {
    buildTypes {
        release {
            // TODO: Add your own signing config for the release build.
            signingConfig = signingConfigs.getByName("debug")
        }
    }
}''',
      });
      expect(failedIds(r), contains('AEG-A08'));
    });

    test('release signing from key.properties is fine', () async {
      final r = await audit({
        'android/app/build.gradle': '''
android {
    signingConfigs {
        release {
            storePassword keystoreProperties['storePassword']
        }
    }
    buildTypes {
        release {
            signingConfig signingConfigs.release
        }
    }
}''',
      });
      expect(result(r, 'AEG-A08').status, RuleStatus.passed);
      expect(result(r, 'AEG-A09').status, RuleStatus.passed);
    });

    test('network security config trusting user CAs', () async {
      final r = await audit({
        'android/app/src/main/AndroidManifest.xml': '''
$manifestHeader
  <application android:allowBackup="false" android:networkSecurityConfig="@xml/nsc"></application>
</manifest>''',
        'android/app/src/main/res/xml/nsc.xml': '''
<network-security-config>
  <base-config><trust-anchors><certificates src="user"/></trust-anchors></base-config>
  <debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>
</network-security-config>''',
      });
      final res = result(r, 'AEG-A04');
      expect(res.status, RuleStatus.failed);
      expect(res.findings, hasLength(1), reason: 'debug-overrides is allowed');
    });
  });

  group('iOS', () {
    test('ATS disabled', () async {
      final r = await audit({
        'ios/Runner/Info.plist': '''
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>NSAppTransportSecurity</key>
  <dict><key>NSAllowsArbitraryLoads</key><true/></dict>
</dict></plist>''',
      });
      expect(failedIds(r), contains('AEG-I01'));
    });
  });

  group('Dart code', () {
    test('secrets, http and TLS bypass', () async {
      final r = await audit({
        'lib/a.dart': r'''
const apiKey = 'q8Zr2LwX9vT4mN7pK1sB';
const tokenKey = 'auth_token';
const url = 'http://api.example-shop.com';
const local = 'http://localhost:8080';
void f() {
  final c = HttpClient()..badCertificateCallback = (c, h, p) => true;
}
''',
      });
      final secrets = result(r, 'AEG-D01');
      expect(secrets.findings, hasLength(1),
          reason: 'tokenKey is a storage key name');
      expect(secrets.findings.single.snippet,
          isNot(contains('q8Zr2LwX9vT4mN7pK1sB')));
      expect(result(r, 'AEG-D02').findings, hasLength(1));
      expect(failedIds(r), contains('AEG-D03'));
    });

    test('pinning-style certificate callback is not a TLS bypass', () async {
      final r = await audit({
        'lib/a.dart': '''
void f() {
  client.badCertificateCallback = (cert, host, port) {
    return sha256.convert(cert.der).toString() == expected;
  };
}
''',
      });
      expect(result(r, 'AEG-D03').status, RuleStatus.passed);
    });

    test('tokens in SharedPreferences and logs', () async {
      final r = await audit({
        'lib/a.dart': r'''
Future<void> save(String token) async {
  final prefs = await SharedPreferences.getInstance();
  await prefs.setString('auth_token', token);
  await prefs.setBool('onboarding_done', true);
  await prefs.setBool('remember_session', true);
  print('token is $token');
  if (kDebugMode) print('debug only $token');
}
''',
      });
      expect(result(r, 'AEG-D04').findings, hasLength(1));
      expect(result(r, 'AEG-D08').findings, hasLength(1));
    });

    test('inline suppression', () async {
      final r = await audit({
        'lib/a.dart': '''
// aegis:ignore AEG-D02
const url = 'http://intranet.corp/api';
''',
      });
      final res = result(r, 'AEG-D02');
      expect(res.status, RuleStatus.passed);
      expect(res.suppressed, 1);
    });
  });

  group('Protection correctness', () {
    group('AEG-P05 App Check', () {
      String pubspec(List<String> packages) =>
          'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n'
          '${packages.map((p) => '  $p: any\n').join()}';

      test('does not apply when Firebase only sends notifications', () async {
        final r = await audit({
          'pubspec.yaml': pubspec(
              ['firebase_core', 'firebase_messaging', 'firebase_analytics']),
        });
        final p05 = result(r, 'AEG-P05');
        expect(p05.status, RuleStatus.notApplicable);
        expect(p05.note, contains('Cloud Messaging'));
      });

      test('names each protectable service used without App Check', () async {
        final r = await audit({
          'pubspec.yaml': pubspec([
            'firebase_core',
            'firebase_messaging',
            'cloud_firestore',
            'firebase_auth'
          ]),
        });
        expect(failedIds(r), contains('AEG-P05'));
        expect(result(r, 'AEG-P05').findings.single.message,
            'Cloud Firestore, Firebase Authentication used without Firebase App Check.');
      });

      test('passes once App Check is added', () async {
        final r = await audit({
          'pubspec.yaml': pubspec(
              ['firebase_core', 'cloud_firestore', 'firebase_app_check']),
        });
        expect(result(r, 'AEG-P05').status, RuleStatus.passed);
      });
    });

    test('App Check debug provider must be guarded', () async {
      const pubspec =
          'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n  firebase_core: any\n  firebase_app_check: any\n';
      final bad = await audit({
        'pubspec.yaml': pubspec,
        'lib/a.dart':
            'f() => FirebaseAppCheck.instance.activate(androidProvider: AndroidProvider.debug);',
      });
      expect(failedIds(bad), contains('AEG-P06'));
      final good = await audit({
        'pubspec.yaml': pubspec,
        'lib/a.dart': '''
f() => FirebaseAppCheck.instance.activate(
  androidProvider: kDebugMode ? AndroidProvider.debug : AndroidProvider.playIntegrity,
);''',
      });
      expect(result(good, 'AEG-P06').status, RuleStatus.passed);
    });

    test('AEG-P10 judges only commands that build a release', () async {
      Future<List<String>> found(Map<String, String> files) async => [
            for (final f in result(
                    await audit({'lib/a.dart': 'void f() {}', ...files}),
                    'AEG-P10')
                .findings)
              '${f.file}:${f.line} ${f.message}'
          ];

      expect(
          await found({
            'scripts/build.sh': r'''
#!/bin/bash
# flutter build apk is run by CI
echo "Run flutter build apk yourself"
flutter build apk --debug   # quick check
flutter build ios --simulator && flutter build ipa --profile
flutter build appbundle \
  --obfuscate \
  --split-debug-info=build/symbols
flutter build apk --release # --obfuscate later
flutter build apk --debug && flutter build ipa --export-method app-store
''',
            '.github/workflows/release.yml': '''
jobs:
  build:
    steps:
      - name: Run flutter build apk
        run: flutter build apk --release --obfuscate --split-debug-info=x
      - run: flutter build appbundle
''',
            'Jenkinsfile': '''
// sh 'flutter build apk'
sh 'flutter build apk --release'
''',
          }),
          unorderedEquals([
            'scripts/build.sh:9 "flutter build apk --release" has no --obfuscate.',
            'scripts/build.sh:10 "flutter build ipa --export-method app-store" '
                'has no --obfuscate.',
            '.github/workflows/release.yml:6 "flutter build appbundle" has no '
                '--obfuscate.',
            'Jenkinsfile:2 "flutter build apk --release" has no --obfuscate.',
          ]));

      final none = await audit({
        'lib/a.dart': 'void f() {}',
        'scripts/build.sh': '# flutter build apk\nflutter build apk --debug\n',
      });
      expect(result(none, 'AEG-P10').status, RuleStatus.notApplicable,
          reason: 'no release build to judge is not a pass');
    });

    test('profile decides which rules run', () async {
      final l1 = await audit({'lib/a.dart': 'void f() {}'}, profile: 'l1');
      expect(result(l1, 'AEG-P10').status, RuleStatus.outOfProfile);
      final r = await audit({'lib/a.dart': 'void f() {}'}, profile: 'l1+r');
      expect(result(r, 'AEG-P10').status, isNot(RuleStatus.outOfProfile));
    });
  });

  group('Example app', () {
    test('every category fires on example/vulnerable_app', () async {
      final r = await runAudit('example/vulnerable_app', offline: true);
      final ids = failedIds(r);
      for (final id in [
        'AEG-A01', 'AEG-A02', 'AEG-A03', 'AEG-A04', 'AEG-A05', 'AEG-A06', //
        'AEG-A07', 'AEG-A08', 'AEG-A09', 'AEG-A10', //
        'AEG-I01', 'AEG-I02', 'AEG-I03', 'AEG-I04', //
        'AEG-D01', 'AEG-D02', 'AEG-D03', 'AEG-D04', 'AEG-D05', 'AEG-D06', //
        'AEG-D07', 'AEG-D08', 'AEG-D09', //
        'AEG-P06', 'AEG-P07', 'AEG-P08',
        'AEG-P09', 'AEG-P10', //
        'AEG-C02',
      ]) {
        expect(ids, contains(id), reason: id);
      }
      expect(r.score.value, lessThan(50));
      expect(r.score.grade, 'F');
    });
  });

  group('Real-world patterns', () {
    test('logging behind a config flag is not reported', () async {
      final r = await audit({
        'lib/a.dart': '''
Dio build(NetworkConfig config) {
  final dio = Dio();
  dio.interceptors.addAll([
    AuthInterceptor(),
    if (config.enableLogging)
      LogInterceptor(requestBody: true, responseBody: true),
  ]);
  return dio;
}
void push(String token) {
  if (!AppConfig.instance.enableLogging) return;
  debugPrint('push token \$token');
}
''',
      });
      expect(result(r, 'AEG-D08').status, RuleStatus.passed);
    });

    test('a PEM header alone is not a private key', () async {
      final r = await audit({
        'lib/pem.dart': r'''
const beginKey = '-----BEGIN PRIVATE KEY-----';
const endKey = '-----END PRIVATE KEY-----';
const realKey = '-----BEGIN PRIVATE KEY-----\nTHISISNOTAREALKEYTHISISNOTAREALKEYTHISISNOTAREALKEY0123456789ab\n-----END PRIVATE KEY-----';
const splitKey = '-----BEGIN PRIVATE KEY-----\n'
    'THISISNOTAREALKEYTHISISNOTAREALKEYTHISISNOTAREALKEY0123456789ab';
''',
      });
      final lines = result(r, 'AEG-D01').findings.map((f) => f.line).toList();
      expect(lines, [3, 4]);
    });

    test('local_auth without visible calls is not a pass', () async {
      final r = await audit({
        'pubspec.yaml':
            'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n  local_auth: any\n',
        'lib/a.dart': 'void f() {}',
      });
      expect(result(r, 'AEG-P08').status, RuleStatus.notApplicable);
    });

    test('git and path dependencies are scanned, pub.dev packages are not',
        () async {
      final dir = Directory.systemTemp.createTempSync('aegis_pkgs_');
      addTearDown(() => dir.deleteSync(recursive: true));
      void write(String path, String content) {
        final f = File(p.join(dir.path, path));
        f.parent.createSync(recursive: true);
        f.writeAsStringSync(content);
      }

      write('app/pubspec.yaml', '''
name: app
dependencies:
  flutter:
    sdk: flutter
  erp_auth:
    path: ../erp_auth
  some_lib: ^1.0.0
''');
      write('app/pubspec.lock', '''
packages:
  erp_auth:
    dependency: "direct main"
    description:
      path: "../erp_auth"
      relative: true
    source: path
    version: "0.1.0"
  some_lib:
    dependency: "direct main"
    description:
      name: some_lib
      url: "https://pub.dev"
    source: hosted
    version: "1.0.0"
''');
      write('app/.dart_tool/package_config.json', '''
{"configVersion": 2, "packages": [
  {"name": "erp_auth", "rootUri": "../../erp_auth", "packageUri": "lib/", "languageVersion": "3.0"},
  {"name": "some_lib", "rootUri": "../../hosted/some_lib", "packageUri": "lib/", "languageVersion": "3.0"},
  {"name": "app", "rootUri": "../", "packageUri": "lib/", "languageVersion": "3.0"}
]}''');
      write('app/lib/main.dart', 'void main() {}');
      write('erp_auth/lib/src/vault.dart', '''
Future<bool> unlock() => LocalAuthentication().authenticate(localizedReason: 'x');
const apiKey = 'q8Zr2LwX9vT4mN7pK1sB';
''');
      write('hosted/some_lib/lib/x.dart',
          "const apiKey = 'Zx9AbCdEfGhIjKlMnOpQ';");

      final r = await runAudit(p.join(dir.path, 'app'),
          config: AegisConfig(profile: ProfileSet.tryParse('l2')!),
          offline: true);
      expect(r.scannedPackages, ['erp_auth']);
      final secrets = result(r, 'AEG-D01').findings;
      expect(secrets, hasLength(1));
      expect(secrets.single.file, 'package:erp_auth/src/vault.dart');
      expect(secrets.single.line, 2);

      final off = await runAudit(p.join(dir.path, 'app'),
          config: AegisConfig(scanPackages: false), offline: true);
      expect(off.scannedPackages, isEmpty);
      expect(result(off, 'AEG-D01').status, RuleStatus.passed);
    });
  });

  group('False positives seen in real code', () {
    test('a password hash is not a secret, the password is', () async {
      final r = await audit({
        'lib/a.dart': '''
const passwordHash = '2b15417c77cc02f9fe4e1e5cb3f0cc77028dd0651d8a474218c43411e85c5a6c';
const tokenSha256 = '7e489fefc0e06d46e4cb86e5d288cf4fd45884169795873d6047c393d80d512b';
const demoPassword = 'manager_demo_2026';
''',
      });
      final secrets = result(r, 'AEG-D01').findings;
      expect(secrets, hasLength(1));
      expect(secrets.single.line, 3);
    });

    test('a bare http:// prefix and class names in strings', () async {
      final r = await audit({
        'lib/a.dart': '''
bool isHttp(String v) => v.startsWith('http://');
const engines = ['RC4Engine'];
final weak = StreamCipher('RC4');
final weak2 = Cipher('RC4/NONE/NoPadding');
''',
      });
      expect(result(r, 'AEG-D02').status, RuleStatus.passed);
      final d05 = result(r, 'AEG-D05').findings.map((f) => f.line).toList();
      expect(d05, [3, 4]);
    });
  });

  group('Rule metadata', () {
    test('every rule has a unique id and its own pass title', () {
      final ids = allRules.map((r) => r.meta.id).toList();
      expect(ids.toSet(), hasLength(ids.length));
      for (final r in allRules) {
        final m = r.meta;
        expect(m.passTitle.en, isNot(m.title.en),
            reason: '${m.id} has no pass title');
        expect(m.passTitle.ar, isNotEmpty, reason: m.id);
      }
    });
  });

  group('Reports', () {
    test('all formats render', () async {
      final r = await runAudit('example/vulnerable_app', offline: true);
      expect(renderJson(r), contains('"tool": "aegis"'));
      expect(renderSarif(r), contains('"version": "2.1.0"'));
      expect(renderMarkdown(r, lang: 'ar'), contains('dir="rtl"'));
      expect(renderHtml(r), contains('<!doctype html>'));
      expect(ConsoleReporter(color: false).render(r), contains('AEG-A01'));
      final passedLines = ConsoleReporter(color: false)
          .render(r)
          .split('\n')
          .where((l) => l.trimLeft().startsWith('✓ '));
      expect(passedLines.join('\n'), isNot(contains('No runtime protection')));
    });
  });
}
