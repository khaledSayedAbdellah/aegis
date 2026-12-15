import 'dart:convert';
import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import 'cli_test.dart' show aegis;

/// The SARIF report as GitHub code scanning reads it.
Future<AuditReport> audit(Map<String, String> files) async {
  final dir = Directory.systemTemp.createTempSync('aegis_sarif_');
  addTearDown(() => dir.deleteSync(recursive: true));
  ({
    'pubspec.yaml': 'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n',
    'aegis.yaml': 'profile: l2+r\n',
    ...files,
  }).forEach((path, content) {
    File(p.join(dir.path, path))
      ..parent.createSync(recursive: true)
      ..writeAsStringSync(content);
  });
  return runAudit(dir.path, offline: true);
}

List<Map<String, dynamic>> results(AuditReport r) => [
      for (final x
          in (jsonDecode(renderSarif(r)) as Map)['runs'][0]['results'] as List)
        x as Map<String, dynamic>
    ];

String fingerprint(Map<String, dynamic> result) =>
    result['partialFingerprints']['aegis/v1'] as String;

void main() {
  test('equal findings in one file have fingerprints of their own', () async {
    final r = await audit({
      'lib/a.dart': "void f(String token) {\n  print('token=\$token');\n"
          "  print('token=\$token');\n  print('token=\$token');\n}\n",
    });
    final d08 = results(r).where((x) => x['ruleId'] == 'AEG-D08').toList();
    expect(d08, hasLength(3));
    final first = Baseline.fingerprint(
        r.results.firstWhere((x) => x.meta.id == 'AEG-D08').findings.first);
    // The first keeps the fingerprint it always had, so alerts stay open.
    expect(d08.map(fingerprint), [first, '$first-2', '$first-3']);
  });

  test('findings that differ keep the plain fingerprint', () async {
    final r = await audit({
      'lib/a.dart': "void f(String token, String otp) {\n"
          "  print('token=\$token');\n  print('otp=\$otp');\n}\n",
    });
    final prints = results(r).map(fingerprint).toList();
    expect(prints.toSet(), hasLength(prints.length));
    expect(prints.where((x) => x.contains('-')), isEmpty);
  });

  Map<String, dynamic> location(Map<String, dynamic> result) =>
      result['locations'][0]['physicalLocation'] as Map<String, dynamic>;

  test('a path is written as a URI: spaces and Arabic letters are encoded',
      () async {
    final r = await audit({
      'lib/my file.dart': "void f(String token) => print('token=\$token');\n",
      'lib/ملف.dart': "void g(String token) => print('token=\$token');\n",
    });
    final uris = {
      for (final x in results(r))
        if (x['ruleId'] == 'AEG-D08')
          location(x)['artifactLocation']['uri'] as String
    };
    expect(uris, {'lib/my%20file.dart', 'lib/%D9%85%D9%84%D9%81.dart'});
  });

  test('a place inside an APK is given on the project file, in the message',
      () async {
    final dir = Directory.systemTemp.createTempSync('aegis_sarif_');
    addTearDown(() => dir.deleteSync(recursive: true));
    final r = await runAudit(dir.path,
        apkPath: p.absolute('test/fixtures/apk/vulnerable.apk'), offline: true);
    final inApk = [
      for (final x in r.results)
        for (final f in x.findings)
          if (f.file?.contains('!/') ?? false) f
    ];
    expect(inApk, isNotEmpty);
    final sarif = [
      for (final x in (jsonDecode(renderSarif(r, projectFile: 'build.gradle'))
          as Map)['runs'][0]['results'] as List)
        x as Map<String, dynamic>
    ];
    for (final x in sarif) {
      final uri = location(x)['artifactLocation']['uri'] as String;
      expect(uri, isNot(contains('!')));
    }
    final b06 = sarif.firstWhere((x) => x['ruleId'] == 'AEG-B06');
    expect(location(b06)['artifactLocation']['uri'], 'build.gradle');
    expect(location(b06), isNot(contains('region')));
    expect(b06['message']['text'], contains('(vulnerable.apk!/'));
  });

  test('aegis names a file of the project for places inside its APK', () async {
    // A native Android project: there is no pubspec.yaml to point at.
    final dir = Directory.systemTemp.createTempSync('aegis_sarif_');
    addTearDown(() => dir.deleteSync(recursive: true));
    File(p.join(dir.path, 'settings.gradle'))
        .writeAsStringSync("include ':app'\n");
    File(p.join(dir.path, 'app/src/main/AndroidManifest.xml'))
      ..parent.createSync(recursive: true)
      ..writeAsStringSync(
          '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
          '<application/></manifest>\n');
    File(p.join(dir.path, 'app/build.gradle'))
        .writeAsStringSync('android {}\n');
    final out = p.join(dir.path, 'out', 'r');
    final run = await aegis([
      dir.path,
      '--apk',
      p.absolute('test/fixtures/apk/vulnerable.apk'),
      '--offline',
      '--no-pub-get',
      '-f',
      'sarif',
      '-o',
      out
    ]);
    expect(run.exitCode, isNot(2), reason: '${run.stdout}${run.stderr}');
    final sarif = jsonDecode(File('$out.sarif').readAsStringSync()) as Map;
    final uris = {
      for (final x in sarif['runs'][0]['results'] as List)
        (x as Map<String, dynamic>)['locations'][0]['physicalLocation']
            ['artifactLocation']['uri']
    };
    expect(uris, isNotEmpty);
    expect(uris, isNot(contains('pubspec.yaml')));
    expect(uris, contains('settings.gradle'));
  });
}
