import 'dart:convert';
import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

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
}
