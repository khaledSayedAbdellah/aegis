import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:aegis/src/ignore_comment.dart' show xmlTagStart;
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

/// `aegis:ignore` in XML, where a comment can't go inside a tag: a comment
/// above the tag covers the attributes written on its later lines.
Future<AuditReport> audit(Map<String, String> files) async {
  final dir = Directory.systemTemp.createTempSync('aegis_xml_ignore_');
  addTearDown(() => dir.deleteSync(recursive: true));
  ({
    'pubspec.yaml': 'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n',
    ...files,
  }).forEach((path, content) {
    File(p.join(dir.path, path))
      ..parent.createSync(recursive: true)
      ..writeAsStringSync(content);
  });
  return runAudit(dir.path, offline: true, today: DateTime(2026, 12, 15));
}

RuleResult result(AuditReport r, String id) =>
    r.results.firstWhere((x) => x.meta.id == id);

const _manifest = 'android/app/src/main/AndroidManifest.xml';

/// The manifest of `flutter create`, with [comment] above `<application`.
String flutterManifest(String comment) => '''
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    $comment
    <application
        android:label="shop"
        android:name="\${applicationName}"
        android:allowBackup="true"
        android:usesCleartextTraffic="true"
        android:icon="@mipmap/ic_launcher">
        <activity
            android:name=".MainActivity"
            android:exported="true"
            android:taskAffinity="com.example.task"
            android:launchMode="singleTask">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
        <service
            android:name=".SyncService"
            android:exported="true" />
    </application>
</manifest>
''';

void main() {
  test('the findings point inside the tag, where no comment can go', () async {
    final r = await audit({_manifest: flutterManifest('')});
    expect(result(r, 'AEG-A02').findings.single.line, 6);
    expect(result(r, 'AEG-A03').findings.single.line, 7);
  });

  test('a comment above a tag covers its attributes on later lines', () async {
    final r = await audit({
      _manifest: flutterManifest('<!-- aegis:ignore AEG-A02, AEG-A03 '
          'until:2027-06-30 reason:"kiosk app, no user data" -->'),
    });
    for (final id in ['AEG-A02', 'AEG-A03']) {
      final res = result(r, id);
      expect(res.findings, isEmpty, reason: id);
      expect(res.ignored.single.note.reason, 'kiosk app, no user data',
          reason: id);
      expect(res.ignored.single.line, anyOf(6, 7), reason: id);
    }
  });

  test('it covers that tag only', () async {
    final r = await audit({
      _manifest:
          flutterManifest('<!-- aegis:ignore AEG-A06, AEG-A17, AEG-A02 -->'),
    });
    // The activity and the service are other tags, further down.
    expect(result(r, 'AEG-A06').findings, isNotEmpty);
    expect(result(r, 'AEG-A17').findings, isNotEmpty);
    expect(result(r, 'AEG-A02').findings, isEmpty);
  });

  test('a comment above a nested tag covers that tag', () async {
    final manifest = flutterManifest('').replaceFirst(
        '        <service\n',
        '        <!-- aegis:ignore AEG-A06 -->\n'
            '        <service\n');
    final r = await audit({_manifest: manifest});
    final a06 = result(r, 'AEG-A06');
    expect(a06.suppressed, 1);
    // The activity is the launcher, so the service was the only finding.
    expect(a06.findings, isEmpty);
  });

  test('a comment for another rule hides nothing', () async {
    final r = await audit({
      _manifest: flutterManifest('<!-- aegis:ignore AEG-A01 -->'),
    });
    expect(result(r, 'AEG-A02').findings, hasLength(1));
    expect(result(r, 'AEG-A02').suppressed, 0);
  });

  test('a ">" inside a value does not end the tag early', () async {
    final manifest = '''
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <!-- aegis:ignore AEG-A02 -->
    <application
        android:label="a > b"
        android:allowBackup="true">
    </application>
</manifest>
''';
    final r = await audit({_manifest: manifest});
    expect(result(r, 'AEG-A02').suppressed, 1);
  });

  test('a comment two tags up does not reach a closed tag', () async {
    final manifest = '''
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <!-- aegis:ignore AEG-A02 -->
    <uses-permission android:name="android.permission.INTERNET" />
    <application
        android:allowBackup="true">
    </application>
</manifest>
''';
    final r = await audit({_manifest: manifest});
    expect(result(r, 'AEG-A02').findings, hasLength(1));
  });

  test('where a tag starts', () {
    final lines = '''
<?xml version="1.0"?>
<!-- <application
     a comment is not a tag -->
<root a="x > y"
    b='<z>'>
  <![CDATA[ <not a tag ]]>
  <item
      c="1"
      d="2"/>
  <next/>
</root>'''
        .split('\n');
    expect(xmlTagStart(lines, 3), isNull, reason: 'inside a comment');
    expect(xmlTagStart(lines, 5), 4, reason: 'quotes hide ">" and "<"');
    expect(xmlTagStart(lines, 6), isNull);
    expect(xmlTagStart(lines, 7), isNull, reason: 'CDATA is not a tag');
    expect(xmlTagStart(lines, 8), 7);
    expect(xmlTagStart(lines, 9), 7);
    expect(xmlTagStart(lines, 10), isNull);
    expect(xmlTagStart(lines, 1), isNull);
  });

  test('Info.plist: a value under its key, as before', () async {
    final r = await audit({
      'ios/Runner/Info.plist': '''
<plist version="1.0">
<dict>
    <!-- aegis:ignore AEG-I04 -->
    <key>UIFileSharingEnabled</key>
    <true/>
</dict>
</plist>
''',
    });
    expect(result(r, 'AEG-I04').suppressed, 1);
  });
}
