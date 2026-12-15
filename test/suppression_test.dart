import 'dart:convert';
import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

/// How `aegis:ignore` comments behave without any option. These tests were
/// written against 2.0.1, before `until:` and `reason:` existed: they must
/// keep passing unchanged.
Future<AuditReport> audit(Map<String, String> files,
    {String aegisYaml = 'profile: l2+r\n'}) async {
  final dir = Directory.systemTemp.createTempSync('aegis_ignore_');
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

RuleResult result(AuditReport r, String id) =>
    r.results.firstWhere((x) => x.meta.id == id);

void main() {
  /// The lines of AEG-D02 (cleartext URL) still reported for [source].
  Future<(String, int)> d02(String source) async {
    final r = result(await audit({'lib/a.dart': source}), 'AEG-D02');
    return ([for (final f in r.findings) f.line].join(','), r.suppressed);
  }

  const url = "'http://intranet.corp/api'";

  group('Dart', () {
    test('without a comment the finding is reported', () async {
      expect(await d02('const a = $url;\n'), ('1', 0));
    });

    test('the same line and the line below are hidden, no others', () async {
      expect(await d02('const a = $url; // aegis:ignore AEG-D02\n'), ('', 1));
      expect(await d02('// aegis:ignore AEG-D02\nconst a = $url;\n'), ('', 1));
      expect(
          await d02('// aegis:ignore AEG-D02\n\nconst a = $url;\n'), ('3', 0));
      expect(await d02('const a = $url;\n// aegis:ignore AEG-D02\n'), ('1', 0));
      expect(
          await d02('// aegis:ignore AEG-D02\nconst a = $url;\n'
              'const b = $url;\n'),
          ('3', 1));
    });

    test('block comments, several ids, lower case and words after the id',
        () async {
      for (final comment in [
        '/* aegis:ignore AEG-D02 */',
        '// aegis:ignore AEG-D01, AEG-D02',
        '// aegis:ignore AEG-D01 AEG-D02',
        '// aegis:ignore aeg-d02',
        '// aegis: ignore AEG-D02',
        '// aegis:ignore AEG-D02 only inside the VPN',
        '// the intranet. aegis:ignore AEG-D02',
      ]) {
        expect(await d02('$comment\nconst a = $url;\n'), ('', 1),
            reason: comment);
      }
    });

    test('another rule, no id, and text that is not a comment hide nothing',
        () async {
      for (final line in [
        '// aegis:ignore AEG-D01',
        '// aegis:ignore',
        '// ignore AEG-D02',
        "const s = 'aegis:ignore AEG-D02';",
      ]) {
        expect(await d02('$line\nconst a = $url;\n'), ('2', 0), reason: line);
      }
    });

    test('aegis:ignore-file hides the rule in the whole file only', () async {
      final r = await audit({
        'lib/a.dart': '// aegis:ignore-file AEG-D02\n'
            'import "dart:io";\n\nconst a = $url;\n\nconst b = $url;\n'
            'final k = HttpClient()..badCertificateCallback = (a, b, c) => true;\n',
        'lib/b.dart': 'const c = $url;\n',
      });
      final res = result(r, 'AEG-D02');
      expect([for (final f in res.findings) '${f.file}:${f.line}'],
          ['lib/b.dart:1']);
      expect(res.suppressed, 2);
      expect(result(r, 'AEG-D03').findings, hasLength(1),
          reason: 'other rules still run on the file');
    });

    test('the place of aegis:ignore-file in the file does not matter',
        () async {
      expect(await d02('const a = $url;\n\n// aegis:ignore-file AEG-D02\n'),
          ('', 1));
    });
  });

  group('other files', () {
    test('Gradle: same line and line above', () async {
      Future<(int, int)> a09(String body) async {
        final r = result(
            await audit({
              'android/app/src/main/AndroidManifest.xml':
                  '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application/></manifest>',
              'android/app/build.gradle': body,
            }),
            'AEG-A09');
        return (r.findings.length, r.suppressed);
      }

      const secret = 'storePassword "swordfish-9"';
      expect(await a09('$secret\n'), (1, 0));
      expect(await a09('$secret // aegis:ignore AEG-A09\n'), (0, 1));
      expect(await a09('// aegis:ignore AEG-A09\n$secret\n'), (0, 1));
      expect(await a09('// aegis:ignore AEG-A09\n\n$secret\n'), (1, 0));
      expect(await a09('// aegis:ignore AEG-A10\n$secret\n'), (1, 0));
      expect(await a09('// aegis:ignore aeg-a09\n$secret\n'), (0, 1));
    });

    test('AndroidManifest.xml', () async {
      Future<(int, int)> a02(String comment) async {
        final r = result(
            await audit({
              'android/app/src/main/AndroidManifest.xml':
                  '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
                      '$comment\n'
                      '<application android:allowBackup="true"/>\n</manifest>',
            }),
            'AEG-A02');
        return (r.findings.length, r.suppressed);
      }

      expect(await a02(''), (1, 0));
      expect(await a02('<!-- aegis:ignore AEG-A02 -->'), (0, 1));
      expect(await a02('<!-- aegis:ignore AEG-A03 -->'), (1, 0));
    });

    test('only a whole id hides, as in Dart', () async {
      Future<(int, int)> a02(String comment) async {
        final r = result(
            await audit({
              'android/app/src/main/AndroidManifest.xml':
                  '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
                      '$comment\n'
                      '<application android:allowBackup="true"/>\n</manifest>',
            }),
            'AEG-A02');
        return (r.findings.length, r.suppressed);
      }

      // An id that holds the rule's id is another rule.
      expect(await a02('<!-- aegis:ignore AEG-A020 -->'), (1, 0));
      expect(await a02('<!-- aegis:ignore XAEG-A02 -->'), (1, 0));
      // An id before the comment, or in words after the ids, is only text.
      expect(await a02('<!-- AEG-A02 aegis:ignore AEG-A03 -->'), (1, 0));
      expect(await a02('<!-- aegis:ignore AEG-A03 (AEG-A02 is wanted) -->'),
          (1, 0));
      // Several ids, commas, lower case.
      expect(await a02('<!-- aegis:ignore AEG-A03, aeg-a02 -->'), (0, 1));
    });

    test('a custom rule is not hidden by a longer id', () async {
      final r = await audit({
        'notes.txt': 'TODO one # aegis:ignore X-TODO-LATER\n',
      }, aegisYaml: '''
custom_rules:
  - {id: X-TODO, title: t, severity: low, pattern: "TODO \\\\w+", message: "{match}", fix: f}
''');
      expect(result(r, 'X-TODO').findings, hasLength(1));
      expect(result(r, 'X-TODO').suppressed, 0);
    });

    test('Info.plist and a workflow file', () async {
      final r = await audit({
        'ios/Runner/Info.plist': '<plist version="1.0"><dict>\n'
            '<!-- aegis:ignore AEG-I04 -->\n'
            '<key>UIFileSharingEnabled</key><true/>\n</dict></plist>',
        '.github/workflows/r.yml': 'jobs:\n'
            '  # aegis:ignore AEG-P10\n'
            '  - run: flutter build apk --release\n',
        'lib/main.dart': 'void main() {}\n',
      });
      expect(result(r, 'AEG-I04').findings, isEmpty);
      expect(result(r, 'AEG-I04').suppressed, 1);
      expect(result(r, 'AEG-P10').findings, isEmpty);
      expect(result(r, 'AEG-P10').suppressed, 1);
    });

    test('custom rules', () async {
      final r = await audit({
        'lib/a.dart': '// aegis:ignore X-TODO\n// TODO one\n\n// TODO two\n',
        'notes.txt': 'TODO three # aegis:ignore X-TODO\nx\n\nTODO four\n',
      }, aegisYaml: '''
custom_rules:
  - {id: X-TODO, title: t, severity: low, pattern: "TODO \\\\w+", message: "{match}", fix: f}
''');
      final res = result(r, 'X-TODO');
      expect([for (final f in res.findings) f.message],
          unorderedEquals(['TODO two', 'TODO four']));
      expect(res.suppressed, 2);
    });
  });

  group('what a hidden finding does to the report', () {
    test('the rule passes, the score counts it as passed', () async {
      final with_ = await audit({'lib/a.dart': 'const a = $url;\n'});
      final without = await audit({'lib/a.dart': 'const a = 1;\n'});
      final hidden = await audit(
          {'lib/a.dart': '// aegis:ignore AEG-D02\nconst a = $url;\n'});
      expect(result(hidden, 'AEG-D02').status, RuleStatus.passed);
      expect(hidden.score.value, without.score.value);
      expect(hidden.score.value, greaterThan(with_.score.value));
      expect(hidden.suppressed, 1);
    });

    test('the rule still fails when only some findings are hidden', () async {
      final r = result(
          await audit({
            'lib/a.dart': 'const a = $url; // aegis:ignore AEG-D02\n\n'
                'const b = $url;\n'
          }),
          'AEG-D02');
      expect(r.status, RuleStatus.failed);
      expect((r.findings.length, r.suppressed), (1, 1));
    });

    test('a finding about the whole project cannot be hidden by a comment',
        () async {
      final r = result(
          await audit({
            'lib/a.dart': '// aegis:ignore-file AEG-P09\nvoid main() {}\n',
          }),
          'AEG-P09');
      expect(r.findings.single.line, isNull);
      expect(r.suppressed, 0);
    });

    test('an excluded file counts as hidden', () async {
      final r = result(
          await audit({'lib/gen/a.dart': 'const a = $url;\n'},
              aegisYaml: 'exclude: [lib/gen/**]\n'),
          'AEG-D02');
      expect(r.findings, isEmpty);
    });

    test('every report format', () async {
      final r = await audit(
          {'lib/a.dart': 'const a = $url; // aegis:ignore AEG-D02\n'});
      final json = jsonDecode(renderJson(r)) as Map;
      expect((json['summary'] as Map)['suppressed'], 1);
      final rule = (json['rules'] as List)
          .firstWhere((x) => (x as Map)['id'] == 'AEG-D02') as Map;
      expect(rule['findings'], isEmpty);
      expect(rule['status'], 'passed');
      expect(ConsoleReporter(color: false).render(r),
          contains('1 suppressed by aegis:ignore'));
      for (final text in [
        renderSarif(r),
        renderMarkdown(r),
        renderHtml(r),
        ConsoleReporter(color: false).render(r)
      ]) {
        expect(text, isNot(contains('intranet.corp')));
      }
    });
  });

  test('the baseline leaves hidden findings out', () async {
    final hidden = await audit(
        {'lib/a.dart': 'const a = $url; // aegis:ignore AEG-D02\n'});
    final open = await audit({'lib/a.dart': 'const a = $url;\n'});
    int count(AuditReport r) => result(r, 'AEG-D02').newFindings.length;
    expect((count(hidden), count(open)), (0, 1));
  });
}
