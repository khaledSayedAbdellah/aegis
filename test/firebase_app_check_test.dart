import 'dart:convert';
import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:test/test.dart';

/// AEG-P05 on native and cross-platform projects: it reports a missing App
/// Check only for the Firebase services App Check protects.
void main() {
  late Directory root;
  void put(String path, String text) => File('${root.path}/$path')
    ..parent.createSync(recursive: true)
    ..writeAsStringSync(text);
  Future<RuleResult> p05() async {
    final r = await runAudit(root.path,
        config: AegisConfig(profile: ProfileSet.tryParse('l2+r')!),
        offline: true);
    return r.results.singleWhere((x) => x.meta.id == 'AEG-P05');
  }

  setUp(() {
    root = Directory.systemTemp.createTempSync('aegis-app-check-');
    addTearDown(() => root.deleteSync(recursive: true));
  });

  group('native Android', () {
    setUp(() => put('app/src/main/AndroidManifest.xml',
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android"/>'));

    test('Cloud Messaging only does not apply', () async {
      put('app/build.gradle.kts', '''
dependencies {
  implementation(platform("com.google.firebase:firebase-bom:33.7.0"))
  implementation("com.google.firebase:firebase-messaging")
  implementation("com.google.firebase:firebase-analytics")
}''');
      final r = await p05();
      expect(r.status, RuleStatus.notApplicable);
      expect(r.note, contains('Cloud Messaging'));
    });

    test('Firestore from a version catalog without App Check', () async {
      put('app/build.gradle.kts',
          'dependencies { implementation(libs.firebase.firestore) }');
      put('gradle/libs.versions.toml', '''
[libraries]
firebase-firestore = { module = "com.google.firebase:firebase-firestore-ktx" }
''');
      final r = await p05();
      expect(r.status, RuleStatus.failed);
      expect(r.findings.single.file, 'gradle/libs.versions.toml');
      expect(r.findings.single.message,
          'Cloud Firestore used without Firebase App Check.');
    });

    test('a commented-out dependency is not used', () async {
      put('app/build.gradle', '''
dependencies {
  // implementation 'com.google.firebase:firebase-auth'
}''');
      expect((await p05()).status, RuleStatus.notApplicable);
    });

    test('Play Integrity App Check passes', () async {
      put('app/build.gradle', '''
dependencies {
  implementation 'com.google.firebase:firebase-auth'
  implementation 'com.google.firebase:firebase-appcheck-playintegrity'
}''');
      expect((await p05()).status, RuleStatus.passed);
    });
  });

  group('native iOS', () {
    setUp(() => put('App/AppDelegate.swift', 'import UIKit'));

    test('internal Interop pods are not the services themselves', () async {
      put('Podfile', "target 'App' do\n  pod 'FirebaseMessaging'\nend\n");
      put('Podfile.lock', '''
PODS:
  - FirebaseAppCheckInterop (11.6.0)
  - FirebaseAuthInterop (11.6.0)
  - FirebaseMessaging (11.6.0)
''');
      expect((await p05()).status, RuleStatus.notApplicable);
    });

    test('a Swift package product counts, and so does its App Check', () async {
      put('App.xcodeproj/project.pbxproj',
          '/* Begin */ productName = FirebaseStorage; /* End */');
      final missing = await p05();
      expect(missing.status, RuleStatus.failed);
      expect(missing.findings.single.message, startsWith('Cloud Storage'));
      put('App.xcodeproj/project.pbxproj',
          'productName = FirebaseStorage;\nproductName = FirebaseAppCheck;');
      expect((await p05()).status, RuleStatus.passed);
    });

    test('a Firebase/ subspec in the Podfile counts', () async {
      put('Podfile', "pod 'Firebase/Firestore'\n");
      expect((await p05()).status, RuleStatus.failed);
    });
  });

  group('cross-platform', () {
    void packageJson(Map<String, String> deps) =>
        put('package.json', jsonEncode({'dependencies': deps}));

    test('React Native Firebase: messaging, then Firestore, then App Check',
        () async {
      put('src/App.tsx', 'export default function App() { return null; }');
      packageJson({
        'react-native': '*',
        '@react-native-firebase/app': '*',
        '@react-native-firebase/messaging': '*',
      });
      expect((await p05()).status, RuleStatus.notApplicable);
      packageJson({
        'react-native': '*',
        '@react-native-firebase/app': '*',
        '@react-native-firebase/firestore': '*',
      });
      final missing = await p05();
      expect(missing.status, RuleStatus.failed);
      expect(missing.findings.single.file, 'package.json');
      packageJson({
        'react-native': '*',
        '@react-native-firebase/firestore': '*',
        '@react-native-firebase/app-check': '*',
      });
      expect((await p05()).status, RuleStatus.passed);
    });

    test('Firebase web SDK imports in a Capacitor app', () async {
      packageJson({'@capacitor/core': '*', 'firebase': '*'});
      put('src/db.ts', "import { getFirestore } from 'firebase/firestore';\n");
      final missing = await p05();
      expect(missing.status, RuleStatus.failed);
      expect(missing.findings.single.file, 'src/db.ts');
      put('src/check.ts',
          "import { initializeAppCheck } from 'firebase/app-check';\n");
      expect((await p05()).status, RuleStatus.passed);
    });
  });
}
