import 'dart:convert';
import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:aegis/src/ignore_comment.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

/// `until:` and `reason:` of an `aegis:ignore` comment. Comments without
/// them are covered by suppression_test.dart.
final today = DateTime(2027, 2, 28, 23, 30);

Future<AuditReport> audit(Map<String, String> files,
    {DateTime? on, String aegisYaml = 'profile: l2+r\n'}) async {
  final dir = Directory.systemTemp.createTempSync('aegis_until_');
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
  return runAudit(dir.path, offline: true, today: on ?? today);
}

RuleResult result(AuditReport r, String id) =>
    r.results.firstWhere((x) => x.meta.id == id);

const url = "'http://intranet.corp/api'";

/// AEG-D02 for a URL under [comment].
Future<RuleResult> d02(String comment, {DateTime? on}) async => result(
    await audit({'lib/a.dart': '$comment\nconst a = $url;\n'}, on: on),
    'AEG-D02');

void main() {
  group('parsing', () {
    (String?, String?, String?, String) parse(String text) {
      final o = parseIgnoreOptions(text)!;
      return (
        o.note.until == null ? null : isoDay(o.note.until!),
        o.note.badDate,
        o.note.reason,
        o.ids.trim()
      );
    }

    test('dates and reasons, in any order and spacing', () {
      expect(parse('AEG-D02 until:2027-03-01 reason:"VPN only"'),
          ('2027-03-01', null, 'VPN only', 'AEG-D02'));
      expect(parse('AEG-D02 reason: "VPN only" until: 2027-03-01'),
          ('2027-03-01', null, 'VPN only', 'AEG-D02'));
      expect(parse('AEG-D01, AEG-D02 until:2027-03-01, reason: VPN only'),
          ('2027-03-01', null, 'VPN only', 'AEG-D01, AEG-D02'));
      expect(parse("AEG-D02 reason:'it'"), (null, null, 'it', 'AEG-D02'));
      expect(parse('AEG-D02 reason:“مستنيين الشهادة” until:2027-03-01'),
          ('2027-03-01', null, 'مستنيين الشهادة', 'AEG-D02'));
      expect(parse('AEG-D02 reason: VPN only until:2027-03-01'),
          ('2027-03-01', null, 'VPN only', 'AEG-D02'));
    });

    test('the end of the comment is not part of the reason', () {
      expect(parse('AEG-D02 reason: VPN only */ final x = 1;').$3, 'VPN only');
      expect(parse('AEG-A02 reason: VPN only -->').$3, 'VPN only');
      expect(parse('AEG-A02 until:2027-03-01-->').$1, '2027-03-01');
      expect(parse('AEG-D02 reason: one\nreason two').$3, 'one');
    });

    test('a date that is not one is kept to be reported', () {
      for (final bad in [
        '2027-13-01', '2027-02-30', '2027-3-1', '01/03/2027', //
        '2027-03-01T10:00', 'soon', 'Q3',
      ]) {
        expect(parse('AEG-D02 until:$bad'), (null, bad, null, 'AEG-D02'),
            reason: bad);
      }
      expect(parse('AEG-D02 until: 2027-13-01').$2, '2027-13-01');
      expect(parse('AEG-D02 until:').$2, '');
      expect(parse('AEG-D02 until:2028-02-29').$1, '2028-02-29');
    });

    test('a date or an id inside a reason is only text', () {
      expect(parse('AEG-D02 reason:"until:2020-01-01 AEG-D01"'),
          (null, null, 'until:2020-01-01 AEG-D01', 'AEG-D02'));
    });

    test('plain words are not options', () {
      for (final text in [
        'AEG-D02',
        'AEG-D02 only inside the VPN',
        'AEG-D02 until the server is ready',
        'AEG-D02 until: the server is ready',
        'AEG-D02 for a good reason',
      ]) {
        expect(parseIgnoreOptions(text), isNull, reason: text);
      }
    });
  });

  group('the end date', () {
    const comment = '// aegis:ignore AEG-D02 until:2027-03-01 reason:"VPN"';

    test('hides until the day before, and reports from that day', () async {
      final before = await d02(comment, on: DateTime(2027, 2, 28, 23, 59));
      expect((before.findings.length, before.suppressed), (0, 1));
      expect(before.status, RuleStatus.passed);

      for (final day in [DateTime(2027, 3, 1), DateTime(2031, 1, 1)]) {
        final after = await d02(comment, on: day);
        expect((after.findings.length, after.suppressed), (1, 0));
        expect(after.status, RuleStatus.failed);
        final note = after.findings.single.endedIgnore!;
        expect(isoDay(note.until!), '2027-03-01');
        expect(note.reason, 'VPN');
      }
    });

    test('a mistyped date hides nothing', () async {
      for (final bad in ['2027-13-01', '2099/01/01', 'never', '']) {
        final r = await d02('// aegis:ignore AEG-D02 until:$bad');
        expect(r.findings.single.endedIgnore?.badDate, bad, reason: bad);
        expect(r.suppressed, 0);
      }
    });

    test('only a reason hides for good', () async {
      final r =
          await d02('// aegis:ignore AEG-D02 reason:"VPN"', on: DateTime(2090));
      expect((r.findings.length, r.suppressed), (0, 1));
      expect(r.ignored.single.note.reason, 'VPN');
    });

    test('a comment that still holds wins over one that ended', () async {
      final r = result(
          await audit({
            'lib/a.dart': '// aegis:ignore AEG-D02 until:2020-01-01\n'
                'const a = $url; // aegis:ignore AEG-D02 until:2028-01-01\n',
          }),
          'AEG-D02');
      expect((r.findings.length, r.suppressed), (0, 1));
      expect(isoDay(r.ignored.single.note.until!), '2028-01-01');
    });

    test('aegis:ignore-file', () async {
      const file = '// aegis:ignore-file AEG-D02 until:2027-03-01\n\n\n'
          'const a = $url;\n\nconst b = $url;\n';
      final before = result(await audit({'lib/a.dart': file}), 'AEG-D02');
      expect((before.findings.length, before.suppressed), (0, 2));
      final after = result(
          await audit({'lib/a.dart': file}, on: DateTime(2027, 3, 1)),
          'AEG-D02');
      expect((after.findings.length, after.suppressed), (2, 0));
    });

    test('several rules in one comment end together, others are untouched',
        () async {
      final files = {
        'lib/a.dart': 'import "dart:io";\n'
            '// aegis:ignore AEG-D02, AEG-D03 until:2027-03-01\n'
            'final k = HttpClient()..badCertificateCallback = (a, b, c) => true; const a = $url;\n',
      };
      int count(AuditReport r, String id) => result(r, id).findings.length;
      final before = await audit(files);
      expect((count(before, 'AEG-D02'), count(before, 'AEG-D03')), (0, 0));
      final after = await audit(files, on: DateTime(2027, 3, 1));
      expect((count(after, 'AEG-D02'), count(after, 'AEG-D03')), (1, 1));
    });

    test('a rule named only in the reason is not hidden', () async {
      expect(
          (await d02('// aegis:ignore AEG-D01 reason:"same as AEG-D02"'))
              .findings,
          hasLength(1));
    });
  });

  test('Gradle, the manifest, Info.plist and YAML files', () async {
    Map<String, String> files(String options) => {
          'android/app/src/main/AndroidManifest.xml':
              '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
                  '<!-- aegis:ignore AEG-A02 $options -->\n'
                  '<application android:allowBackup="true"/>\n</manifest>',
          'android/app/build.gradle':
              'storePassword "swordfish-9" // aegis:ignore AEG-A09 $options\n',
          'ios/Runner/Info.plist': '<plist version="1.0"><dict>\n'
              '<!-- aegis:ignore AEG-I04 $options -->\n'
              '<key>UIFileSharingEnabled</key><true/>\n</dict></plist>',
          '.github/workflows/r.yml': 'jobs:\n'
              '  # aegis:ignore AEG-P10 $options\n'
              '  - run: flutter build apk --release\n',
          'lib/main.dart': 'void main() {}\n',
        };
    const ids = ['AEG-A02', 'AEG-A09', 'AEG-I04', 'AEG-P10'];
    final held = await audit(files('until:2027-03-01 reason:"see AEG-A10"'));
    final ended = await audit(files('until:2027-02-28 reason: ticket 12'));
    for (final id in ids) {
      expect(result(held, id).findings, isEmpty, reason: id);
      expect(result(held, id).ignored.single.note.reason, 'see AEG-A10');
      expect(result(ended, id).findings.single.endedIgnore?.reason, 'ticket 12',
          reason: id);
    }
  });

  test('a rule named only in the reason is not hidden in other files',
      () async {
    final r = await audit({
      'android/app/src/main/AndroidManifest.xml':
          '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application/></manifest>',
      'android/app/build.gradle': 'storePassword "swordfish-9" '
          '// aegis:ignore AEG-A10 reason:"like AEG-A09"\n',
    });
    expect(result(r, 'AEG-A09').findings, hasLength(1));
    expect(result(r, 'AEG-A09').suppressed, 0);
  });

  group('reports', () {
    final files = {
      'lib/a.dart': '// aegis:ignore AEG-D02 until:2027-03-01 reason:"VPN <b>"\n'
          'const a = $url;\n\n'
          'const b = $url; // aegis:ignore AEG-D02 reason:"no end"\n\n'
          'const c = $url; // aegis:ignore AEG-D02\n\n'
          'const d = $url; // aegis:ignore AEG-D02 until:2027-02-01 reason:"old <i>"\n\n'
          'const e = $url; // aegis:ignore AEG-D02 until:someday\n',
    };

    test('JSON', () async {
      final r = await audit(files);
      final json = jsonDecode(renderJson(r)) as Map;
      expect((json['summary'] as Map)['suppressed'], 3);
      expect(json['ignored'], [
        {
          'ruleId': 'AEG-D02', 'file': 'lib/a.dart', 'line': 2, //
          'until': '2027-03-01', 'reason': 'VPN <b>',
        },
        {
          'ruleId': 'AEG-D02', 'file': 'lib/a.dart', 'line': 4, //
          'reason': 'no end',
        },
      ]);
      final d02 = (json['rules'] as List)
          .firstWhere((x) => (x as Map)['id'] == 'AEG-D02') as Map;
      expect([
        for (final f in d02['findings'] as List) (f as Map)['endedIgnore']
      ], [
        {'until': '2027-02-01', 'reason': 'old <i>'},
        {'invalidUntil': 'someday'},
      ]);
    });

    test('console, Markdown and HTML, in both languages', () async {
      final r = await audit(files);
      for (final (lang, ended, title) in [
        ('en', 'ended on 2027-02-01', 'Accepted exceptions (2)'),
        ('ar', 'انتهى يوم 2027-02-01', 'استثناءات مقبولة (2)'),
      ]) {
        final console = ConsoleReporter(lang: lang, color: false).render(r);
        final markdown = renderMarkdown(r, lang: lang);
        final html = renderHtml(r, lang: lang);
        for (final text in [console, markdown, html]) {
          expect(text, contains(ended));
          expect(text, contains(title));
          expect(text, contains('someday'));
          expect(text, contains('no end'));
        }
        expect(console, contains('VPN <b>'));
        for (final text in [markdown, html]) {
          expect(text, contains('VPN &lt;b&gt;'));
          expect(text, isNot(contains('<i>')));
        }
      }
    });

    test('Azure and SARIF say why the finding is back', () async {
      final r = await audit(files);
      expect(renderAzure(r), contains('ended on 2027-02-01'));
      expect(renderSarif(r), contains('ended on 2027-02-01'));
    });

    test('nothing is added without options', () async {
      final r = await audit(
          {'lib/a.dart': 'const c = $url; // aegis:ignore AEG-D02\n'});
      expect(r.suppressed, 1);
      expect(r.ignored, isEmpty);
      expect(renderJson(r), isNot(contains('"ignored"')));
      expect(renderMarkdown(r), isNot(contains('Accepted exceptions')));
      expect(renderHtml(r), isNot(contains('Accepted exceptions')));
      expect(ConsoleReporter(color: false).render(r),
          isNot(contains('Accepted exceptions')));
    });
  });

  test('a finding that is back keeps its fingerprint, so baselines match it',
      () async {
    final plain = await d02('//');
    final back = await d02('// aegis:ignore AEG-D02 until:2020-01-01');
    expect(Baseline.fingerprint(back.findings.single),
        Baseline.fingerprint(plain.findings.single));
  });

  test('the date of the audit is today by default', () async {
    Future<int> count(int days) async {
      final end = DateTime.now().add(Duration(days: days));
      final dir = Directory.systemTemp.createTempSync('aegis_until_');
      addTearDown(() => dir.deleteSync(recursive: true));
      File(p.join(dir.path, 'pubspec.yaml')).writeAsStringSync('name: app\n');
      File(p.join(dir.path, 'lib', 'a.dart'))
        ..parent.createSync()
        ..writeAsStringSync('// aegis:ignore AEG-D02 until:${isoDay(end)}\n'
            'const a = $url;\n');
      final r = await runAudit(dir.path, offline: true);
      return result(r, 'AEG-D02').findings.length;
    }

    expect((await count(3), await count(-3)), (0, 1));
  });
}
