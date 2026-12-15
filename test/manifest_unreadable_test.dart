import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

/// The rules that read the main AndroidManifest.xml say they could not
/// check it when it can't be read, as AEG-A01 does. "Not applicable" would
/// read as nothing to worry about.
Future<AuditReport> audit(List<int>? manifest) async {
  final dir = Directory.systemTemp.createTempSync('aegis_manifest_');
  addTearDown(() => dir.deleteSync(recursive: true));
  File(p.join(dir.path, 'pubspec.yaml')).writeAsStringSync(
      'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n');
  File(p.join(dir.path, 'aegis.yaml')).writeAsStringSync('profile: l2+r\n');
  File(p.join(dir.path, 'lib/main.dart'))
    ..parent.createSync(recursive: true)
    ..writeAsStringSync('void main() {}\n');
  final file =
      File(p.join(dir.path, 'android/app/src/main/AndroidManifest.xml'))
        ..parent.createSync(recursive: true);
  if (manifest != null) file.writeAsBytesSync(manifest);
  return runAudit(dir.path, offline: true);
}

RuleStatus status(AuditReport r, String id) =>
    r.results.firstWhere((x) => x.meta.id == id).status;

const manifestRules = ['AEG-A01', 'AEG-A02', 'AEG-A03', 'AEG-A06', 'AEG-A17'];

const _valid =
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
    '  <application android:allowBackup="true" android:usesCleartextTraffic="true">\n'
    '    <activity android:name=".Main" android:exported="true"/>\n'
    '  </application>\n</manifest>\n';

void main() {
  test('a readable manifest is checked', () async {
    final r = await audit(_valid.codeUnits);
    for (final id in ['AEG-A02', 'AEG-A03']) {
      expect(status(r, id), RuleStatus.failed, reason: id);
    }
  });

  test('a byte that is not UTF-8 leaves every manifest rule incomplete',
      () async {
    final bytes = [..._valid.codeUnits];
    // `é` in Latin-1, in a comment.
    bytes.insertAll(bytes.indexOf(10) + 1,
        [...'<!-- caf'.codeUnits, 0xE9, ...' -->\n'.codeUnits]);
    final r = await audit(bytes);
    for (final id in manifestRules) {
      expect(status(r, id), RuleStatus.incomplete, reason: id);
    }
    expect(r.complete, isFalse);
  });

  test('XML that does not parse leaves every manifest rule incomplete',
      () async {
    final r = await audit('<manifest><application'.codeUnits);
    for (final id in manifestRules) {
      expect(status(r, id), RuleStatus.incomplete, reason: id);
    }
  });

  test('an iOS app without an android folder is complete', () async {
    final dir = Directory.systemTemp.createTempSync('aegis_manifest_');
    addTearDown(() => dir.deleteSync(recursive: true));
    File(p.join(dir.path, 'pubspec.yaml')).writeAsStringSync(
        'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n');
    File(p.join(dir.path, 'lib/main.dart'))
      ..parent.createSync(recursive: true)
      ..writeAsStringSync('void main() {}\n');
    File(p.join(dir.path, 'ios/Runner/Info.plist'))
      ..parent.createSync(recursive: true)
      ..writeAsStringSync('<?xml version="1.0" encoding="UTF-8"?>\n'
          '<plist version="1.0"><dict><key>CFBundleIdentifier</key>'
          '<string>com.example.app</string></dict></plist>\n');
    final r = await runAudit(dir.path, offline: true);
    for (final id in manifestRules) {
      expect(status(r, id), RuleStatus.notApplicable, reason: id);
    }
    expect(r.complete, isTrue);
  });

  test('without an android folder they do not apply', () async {
    final dir = Directory.systemTemp.createTempSync('aegis_manifest_');
    addTearDown(() => dir.deleteSync(recursive: true));
    File(p.join(dir.path, 'pubspec.yaml')).writeAsStringSync('name: app\n');
    File(p.join(dir.path, 'lib/main.dart'))
      ..parent.createSync(recursive: true)
      ..writeAsStringSync('void main() {}\n');
    final r = await runAudit(dir.path, offline: true);
    for (final id in manifestRules) {
      expect(status(r, id), isNot(RuleStatus.incomplete), reason: id);
    }
  });
}
