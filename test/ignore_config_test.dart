import 'dart:convert';
import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

/// `ignore:` in aegis.yaml. What `rules:` does is in rule_settings_test.dart.
///
/// The sample app makes network calls without certificate pinning (AEG-P07,
/// no line) and has two cleartext URLs (AEG-D02).
Directory sample(String aegisYaml, {String comment = '//'}) {
  final dir = Directory.systemTemp.createTempSync('aegis_exceptions_');
  addTearDown(() => dir.deleteSync(recursive: true));
  ({
    'pubspec.yaml': 'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n'
        '  dio: ^5.0.0\n',
    'aegis.yaml': 'profile: l2\n$aegisYaml',
    'lib/a.dart': "import 'package:dio/dio.dart';\n$comment\n"
        "final api = Dio(BaseOptions(baseUrl: 'http://intranet.corp/api'));\n\n"
        "final old = Dio(BaseOptions(baseUrl: 'http://old.corp/api'));\n",
  }).forEach((path, content) {
    File(p.join(dir.path, path))
      ..parent.createSync(recursive: true)
      ..writeAsStringSync(content);
  });
  return dir;
}

Future<AuditReport> audit(String aegisYaml,
        {DateTime? on, String comment = '//'}) =>
    runAudit(sample(aegisYaml, comment: comment).path,
        offline: true, today: on ?? DateTime(2027, 2, 28, 23, 59));

RuleResult result(AuditReport r, String id) =>
    r.results.firstWhere((x) => x.meta.id == id);

const pinning = '''
ignore:
  - rule: AEG-P07
    until: 2027-03-01
    reason: Pinning comes with the new server
''';

Future<ProcessResult> aegis(List<String> args) =>
    Process.run(Platform.resolvedExecutable, ['run', 'bin/aegis.dart', ...args],
        stdoutEncoding: utf8, stderrEncoding: utf8);

void main() {
  group('until the date', () {
    test('the finding is hidden, and listed with its reason', () async {
      final r = await audit(pinning);
      final p07 = result(r, 'AEG-P07');
      expect((p07.findings.length, p07.suppressed), (0, 1));
      final i = r.ignored.single;
      expect((i.ruleId, i.location, i.configured), ('AEG-P07', '', true));
      expect(isoDay(i.note.until!), '2027-03-01');
      expect(i.note.reason, 'Pinning comes with the new server');
      expect(result(r, 'AEG-D02').findings, hasLength(2),
          reason: 'other rules are untouched');
    });

    test('the rule is not shown as passed', () async {
      final r = await audit(pinning);
      expect(result(r, 'AEG-P07').status, RuleStatus.disabled);
      expect(r.passed.map((x) => x.meta.id), isNot(contains('AEG-P07')));
      final off = await audit('rules: {AEG-P07: false}\n');
      expect(r.score.value, off.score.value);
      expect(r.coverage.controls.map((c) => '${c.control.id} ${c.status.name}'),
          off.coverage.controls.map((c) => '${c.control.id} ${c.status.name}'));
    });
  });

  test('from the date the finding is back, as if nothing hid it', () async {
    final plain = await audit('');
    for (final day in [DateTime(2027, 3, 1), DateTime(2030)]) {
      final r = await audit(pinning, on: day);
      final p07 = result(r, 'AEG-P07');
      expect((p07.status, p07.suppressed), (RuleStatus.failed, 0));
      expect(r.score.value, plain.score.value);
      expect(r.ignored, isEmpty);
      final f = p07.findings.single;
      expect(f.endedIgnore?.reason, 'Pinning comes with the new server');
      expect(Baseline.fingerprint(f),
          Baseline.fingerprint(result(plain, 'AEG-P07').findings.single));
    }
  });

  test('only a reason hides for good; the id can be lower case', () async {
    final r = await audit('ignore: [{rule: aeg-p07, reason: VPN only}]\n',
        on: DateTime(2090));
    expect(result(r, 'AEG-P07').findings, isEmpty);
    expect(r.ignored.single.note.until, isNull);
  });

  test('every finding of the rule is covered, those with a line too', () async {
    final r = await audit('ignore: [{rule: AEG-D02, until: 2027-03-01}]\n');
    expect(result(r, 'AEG-D02').suppressed, 2);
    expect(r.ignored.map((i) => i.location), ['lib/a.dart:3', 'lib/a.dart:5']);
  });

  test('two entries for a rule: the one that still holds counts', () async {
    final r = await audit('ignore:\n'
        '  - {rule: AEG-P07, until: 2020-01-01, reason: old}\n'
        '  - {rule: AEG-P07, until: 2028-01-01, reason: new}\n');
    expect(r.ignored.single.note.reason, 'new');
  });

  group('together with a comment', () {
    const comment = '// aegis:ignore AEG-D02 until:2027-03-01 reason:"line"';
    const entry =
        'ignore: [{rule: AEG-D02, until: 2027-06-01, reason: file}]\n';

    test('the comment speaks for its own line', () async {
      final r = await audit(entry, comment: comment);
      expect([
        for (final i in r.ignored) '${i.line} ${i.note.reason} ${i.configured}'
      ], [
        '3 line false',
        '5 file true'
      ]);
    });

    test('an ended comment does not matter while the entry holds', () async {
      final r = await audit(entry, comment: comment, on: DateTime(2027, 4));
      expect(result(r, 'AEG-D02').findings, isEmpty);
      expect(r.ignored.map((i) => i.note.reason), ['file', 'file']);
    });

    test('a comment alone still makes the rule pass', () async {
      final r = await audit('exclude: []\n',
          comment: '// aegis:ignore-file AEG-D02 reason:"line"');
      expect(result(r, 'AEG-D02').status, RuleStatus.passed);
    });
  });

  test('an entry for a rule that finds nothing changes nothing', () async {
    final plain = await audit('');
    final r = await audit('ignore: [{rule: AEG-D06, until: 2027-03-01}]\n');
    expect(result(r, 'AEG-D06').status, result(plain, 'AEG-D06').status);
    expect(r.score.value, plain.score.value);
    expect(r.ignored, isEmpty);
  });

  test('every report names it', () async {
    final held = await audit(pinning);
    final ended = await audit(pinning, on: DateTime(2027, 3, 1));
    expect((jsonDecode(renderJson(held)) as Map)['ignored'], [
      {
        'ruleId': 'AEG-P07',
        'configured': true,
        'until': '2027-03-01',
        'reason': 'Pinning comes with the new server',
      }
    ]);
    for (final lang in ['en', 'ar']) {
      for (final render in [
        (AuditReport r) => ConsoleReporter(lang: lang, color: false).render(r),
        (AuditReport r) => renderMarkdown(r, lang: lang),
        (AuditReport r) => renderHtml(r, lang: lang),
      ]) {
        for (final text in [render(held), render(ended)]) {
          expect(text, contains('Pinning comes with the new server'));
          expect(text, contains('2027-03-01'));
        }
        expect(render(held), contains('aegis.yaml'));
      }
    }
    expect(renderAzure(ended), contains('ended on 2027-03-01'));
  });

  group('mistakes are errors', () {
    void rejects(String yaml, String message) => expect(
        () => AegisConfig.parse(yaml),
        throwsA(isA<FormatException>()
            .having((e) => e.message, 'message', contains(message))),
        reason: yaml);

    test('in the list, the keys and the values', () {
      rejects('ignore: AEG-P07', 'must be a list');
      rejects('ignore: {AEG-P07: 2027-03-01}', 'must be a list');
      rejects('ignore: [AEG-P07]', 'must be a map');
      rejects('ignore: [{until: 2027-03-01}]', 'no rule');
      rejects('ignore: [{rule: AEG-P07}]', 'needs an until: date or a reason');
      rejects('ignore: [{rule: AEG-P07, untill: 2027-03-01}]',
          'unknown setting "untill"');
      for (final bad in ['2027-13-01', '2027-02-30', '01/03/2027', 'soon']) {
        rejects('ignore: [{rule: AEG-P07, until: $bad}]', '"$bad" is not a');
      }
      rejects('ignored: []', 'Did you mean "ignore"?');
    });

    test('empty is fine, and copyWith keeps the entries', () {
      for (final yaml in ['ignore: []', 'ignore:', 'profile: l2']) {
        expect(AegisConfig.parse(yaml).exceptions, isEmpty);
      }
      expect(AegisConfig.parse(pinning).copyWith(lang: 'ar').exceptions.keys,
          ['AEG-P07']);
    });
  });

  test('the command: exit codes, and a rule that does not exist', () async {
    Future<ProcessResult> run(String yaml) => aegis([
          sample('fail_on: medium\nrules: {AEG-D02: off}\n$yaml').path,
          '--offline', '--no-probe', //
        ]);
    final plain = await run('');
    expect(plain.exitCode, 1, reason: '${plain.stdout}');
    final held = await run(
        'ignore: [{rule: AEG-P07, until: 2999-01-01, reason: planned}]\n');
    expect(held.exitCode, 0, reason: '${held.stdout}${held.stderr}');
    expect(held.stdout, contains('planned'));
    final ended = await run('ignore: [{rule: AEG-P07, until: 2020-01-01}]\n');
    expect(ended.exitCode, 1);
    expect(ended.stdout, contains('ended on 2020-01-01'));
    final typo = await run('ignore: [{rule: AEG-P70, until: 2999-01-01}]\n');
    expect(typo.exitCode, 1);
    expect(typo.stderr, contains('ignore: there is no rule "AEG-P70"'));
    final bad = await run('ignore: [{rule: AEG-P07, until: 2027-13-01}]\n');
    expect(bad.exitCode, 2);
  }, timeout: const Timeout(Duration(minutes: 3)));
}
