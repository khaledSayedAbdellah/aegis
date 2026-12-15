import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:aegis/src/util.dart' show redact;
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

/// A secret that one rule hides must not show in the snippet of another
/// rule that reports the same line.
Future<AuditReport> audit(Map<String, String> files,
    {String aegisYaml = 'profile: l2+r\n'}) async {
  final dir = Directory.systemTemp.createTempSync('aegis_mask_');
  addTearDown(() => dir.deleteSync(recursive: true));
  ({
    'pubspec.yaml': 'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n',
    'aegis.yaml': aegisYaml,
    ...files,
  }).forEach((path, content) {
    File(p.join(dir.path, path))
      ..parent.createSync(recursive: true)
      ..writeAsStringSync(content);
  });
  return runAudit(dir.path, offline: true);
}

/// Every snippet of the report, English and Arabic.
List<String> snippets(AuditReport r) => [
      for (final x in r.results)
        for (final f in x.findings) ...[f.snippet, f.snippetAr].nonNulls
    ];

List<Finding> findings(AuditReport r, String id) =>
    r.results.firstWhere((x) => x.meta.id == id).findings;

void main() {
  // The documented example key of AWS: not a real one.
  const awsKey = 'AKIAIOSFODNN7EXAMPLE';
  // Random enough for AEG-D01, in no known key format.
  const secret = 'q8Zr3vK1sBn7Lp2x';

  test('a redacted value shows only its length, none of its characters', () {
    expect(redact('SuperSecret123'), '[redacted, 14 chars]');
    expect(redact('abc'), '[redacted, 3 chars]');
    expect(redact('  $awsKey  '), '[redacted, 20 chars]');
  });

  test('a signing password in Gradle shows none of its characters', () async {
    final r = await audit({
      'android/app/build.gradle': 'android {\n  signingConfigs {\n'
          '    release {\n      storePassword "SuperSecret123"\n    }\n'
          '  }\n}\n',
      'android/app/src/main/AndroidManifest.xml':
          '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
              '<application/></manifest>\n',
    });
    final snippets = [for (final f in findings(r, 'AEG-A09')) f.snippet];
    expect(snippets, ['storePassword = [redacted, 14 chars]']);
  });

  test('a key in a known format is hidden in the snippet of another rule',
      () async {
    final r = await audit({
      'lib/a.dart': "const url = 'http://api.example.com/v1?key=$awsKey';\n",
    });
    expect(findings(r, 'AEG-D02'), hasLength(1));
    expect(findings(r, 'AEG-D02').single.snippet, contains('http://'));
    for (final s in snippets(r)) {
      expect(s, isNot(contains(awsKey)));
    }
  });

  test('also when the rule that finds keys is turned off', () async {
    final r = await audit({
      'lib/a.dart': "const url = 'http://api.example.com/v1?key=$awsKey';\n",
    }, aegisYaml: 'profile: l2+r\nrules:\n  AEG-D01: false\n');
    expect(findings(r, 'AEG-D02'), hasLength(1));
    for (final s in snippets(r)) {
      expect(s, isNot(contains(awsKey)));
    }
  });

  test('a value found by its name is hidden in the same file', () async {
    final r = await audit({
      'lib/a.dart': "const apiSecret = '$secret'; "
          "const url = 'http://intranet.corp/api';\n",
    });
    expect(findings(r, 'AEG-D01'), hasLength(1));
    expect(findings(r, 'AEG-D02'), hasLength(1));
    for (final s in snippets(r)) {
      expect(s, isNot(contains(secret)));
    }
  });

  test('also when its own finding is accepted with aegis:ignore', () async {
    final r = await audit({
      'lib/a.dart': "const apiSecret = '$secret'; "
          "const url = 'http://intranet.corp/api'; // aegis:ignore AEG-D01\n",
    });
    expect(findings(r, 'AEG-D01'), isEmpty);
    expect(findings(r, 'AEG-D02'), hasLength(1));
    expect(findings(r, 'AEG-D02').single.snippet, isNot(contains(secret)));
  });

  test('a snippet cut in the middle of a secret shows none of it', () async {
    // The snippet keeps 137 characters: the cut falls inside the value.
    const head = "const url = 'http://intranet.corp/",
        tail = "'; const apiSecret = '";
    final pad = 'x' * (137 - 8 - head.length - tail.length);
    final line = "$head$pad$tail$secret';";
    final cut = 137 - line.indexOf(secret);
    expect(cut, inInclusiveRange(4, secret.length - 1),
        reason: 'the line must be cut inside the secret');
    final r = await audit({'lib/a.dart': '$line\n'});
    final d02 = findings(r, 'AEG-D02').single.snippet!;
    expect(d02, endsWith('[redacted, 16 chars]...'));
    expect(d02, isNot(contains(secret.substring(0, 4))));
  });

  test('the same text in another file is left alone', () async {
    final r = await audit({
      'lib/a.dart': "const apiSecret = '$secret';\n",
      'lib/b.dart': "const url = 'http://intranet.corp/$secret';\n",
    });
    expect(findings(r, 'AEG-D02').single.snippet, contains(secret));
  });
}
