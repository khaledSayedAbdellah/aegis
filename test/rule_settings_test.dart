import 'dart:convert';
import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

/// What `rules:` of aegis.yaml and a baseline do to a finding about the whole
/// project, which has no line for an `aegis:ignore` comment. Written against
/// the code before `ignore:` existed: these tests must keep passing unchanged.
///
/// The sample app makes network calls without certificate pinning (AEG-P07)
/// and has one cleartext URL (AEG-D02).
Directory sample(String aegisYaml) {
  final dir = Directory.systemTemp.createTempSync('aegis_rules_');
  addTearDown(() => dir.deleteSync(recursive: true));
  ({
    'pubspec.yaml': 'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n'
        '  dio: ^5.0.0\n',
    'aegis.yaml': 'profile: l2\n$aegisYaml',
    'lib/a.dart': "import 'package:dio/dio.dart';\n"
        "final api = Dio(BaseOptions(baseUrl: 'http://intranet.corp/api'));\n",
  }).forEach((path, content) {
    File(p.join(dir.path, path))
      ..parent.createSync(recursive: true)
      ..writeAsStringSync(content);
  });
  return dir;
}

Future<AuditReport> audit(String aegisYaml, {Baseline? baseline}) =>
    runAudit(sample(aegisYaml).path, offline: true, baseline: baseline);

RuleResult result(AuditReport r, String id) =>
    r.results.firstWhere((x) => x.meta.id == id);

void main() {
  test('without settings the finding is reported and has no line', () async {
    final r = result(await audit(''), 'AEG-P07');
    expect(r.status, RuleStatus.failed);
    expect(r.severity, Severity.medium);
    expect((r.findings.single.file, r.findings.single.line), (null, null));
    expect(r.suppressed, 0);
  });

  test('false and off turn a rule off: not failed, not passed, not counted',
      () async {
    final on = await audit('');
    for (final off in ['false', 'off', 'OFF']) {
      final r = await audit('rules: {AEG-P07: $off}\n');
      final p07 = result(r, 'AEG-P07');
      expect(p07.status, RuleStatus.disabled, reason: off);
      expect((p07.findings.length, p07.suppressed, p07.counts), (0, 0, false));
      expect(r.passed.map((x) => x.meta.id), isNot(contains('AEG-P07')));
      expect(r.score.value, greaterThan(on.score.value));
      expect(result(r, 'AEG-D02').status, RuleStatus.failed,
          reason: 'other rules still run');
      final json = jsonDecode(renderJson(r)) as Map;
      final rule = (json['rules'] as List)
          .firstWhere((x) => (x as Map)['id'] == 'AEG-P07') as Map;
      expect(rule['status'], 'disabled');
      for (final text in [
        renderMarkdown(r),
        renderHtml(r),
        ConsoleReporter(color: false).render(r),
      ]) {
        expect(text, isNot(contains('No certificate pinning found')));
      }
    }
  });

  test('rule ids in aegis.yaml can be lower case; true and on change nothing',
      () async {
    expect(result(await audit('rules: {aeg-p07: false}\n'), 'AEG-P07').status,
        RuleStatus.disabled);
    for (final on in ['true', 'on']) {
      expect(result(await audit('rules: {AEG-P07: $on}\n'), 'AEG-P07').status,
          RuleStatus.failed);
    }
  });

  test('a severity replaces the one of the rule', () async {
    final r = result(await audit('rules: {AEG-P07: critical}\n'), 'AEG-P07');
    expect((r.status, r.severity), (RuleStatus.failed, Severity.critical));
  });

  test('a baseline keeps the finding in the score, as a known one', () async {
    final first = await audit('');
    final baseline = Baseline.fromResults(first.results);
    final again = await audit('', baseline: baseline);
    final p07 = result(again, 'AEG-P07');
    expect(p07.status, RuleStatus.failed);
    expect((p07.newFindings.length, p07.knownFindings.length), (0, 1));
    expect(again.score.value, first.score.value);
  });
}
