import 'dart:convert';
import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:aegis/src/ignore_comment.dart' show xmlExtensions, xmlTagStart;
import 'package:aegis/src/rule_docs.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import '../tool/maswe_coverage.dart' show everyRule;
import '../tool/rule_pages.dart' as pages;
import '../tool/rule_pages/example.dart';
import '../tool/rule_pages/examples.dart';

/// The rules that had a page when the pages were added (aegis 2.2.0). Their
/// pages must stay, even after a rule is removed: older reports link to them.
const published = {
  'AEG-A01', 'AEG-A02', 'AEG-A03', 'AEG-A04', 'AEG-A05', 'AEG-A06', //
  'AEG-A07', 'AEG-A08', 'AEG-A09', 'AEG-A10', 'AEG-A11', 'AEG-A12',
  'AEG-A13', 'AEG-A14', 'AEG-A15', 'AEG-A16', 'AEG-A17', //
  'AEG-B01', 'AEG-B02', 'AEG-B03', 'AEG-B04', 'AEG-B05', 'AEG-B06',
  'AEG-B07', 'AEG-B08', 'AEG-B09', 'AEG-B11', 'AEG-B12', 'AEG-B13',
  'AEG-B14', 'AEG-B15', 'AEG-B16', 'AEG-B17', //
  'AEG-C01', 'AEG-C02', 'AEG-C03', 'AEG-C04', 'AEG-C05', //
  'AEG-D01', 'AEG-D02', 'AEG-D03', 'AEG-D04', 'AEG-D05', 'AEG-D06',
  'AEG-D07', 'AEG-D08', 'AEG-D09', 'AEG-D10', 'AEG-D11', 'AEG-D12',
  'AEG-D13', 'AEG-D14', 'AEG-D15', 'AEG-D16', 'AEG-D17', 'AEG-D18',
  'AEG-D19', 'AEG-D20', //
  'AEG-I01', 'AEG-I02', 'AEG-I03', 'AEG-I04', 'AEG-I05', 'AEG-I06',
  'AEG-I07', 'AEG-I08', 'AEG-I09', 'AEG-I10', 'AEG-I11', 'AEG-I12',
  'AEG-I13', 'AEG-I14', //
  'AEG-N01', 'AEG-N02', 'AEG-N03', 'AEG-N04', 'AEG-N05', 'AEG-N06',
  'AEG-N07', 'AEG-N08', 'AEG-N09', //
  'AEG-P05', 'AEG-P06', 'AEG-P07', 'AEG-P08', 'AEG-P09', 'AEG-P10',
  'AEG-P11', 'AEG-P12', 'AEG-P13', 'AEG-P14', 'AEG-P15', //
  'AEG-R01', 'AEG-R02', 'AEG-R03', 'AEG-R04', 'AEG-R05', 'AEG-R06',
  'AEG-R07', 'AEG-R08', 'AEG-R09', 'AEG-R10', //
  'AEG-S01', 'AEG-T01',
};

/// A day before every `until:` of the examples.
final today = DateTime(2026, 12, 15);

/// Writes [files] into a new folder, with a pubspec that depends on Flutter
/// unless [files] has one, and audits it offline with every profile.
Future<AuditReport> auditFiles(Map<String, String> files) async {
  final dir = Directory.systemTemp.createTempSync('aegis_page_');
  addTearDown(() => dir.deleteSync(recursive: true));
  final all = {
    'pubspec.yaml': 'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n',
    ...files,
  };
  all.forEach((path, content) {
    final f = File(p.join(dir.path, path));
    f.parent.createSync(recursive: true);
    f.writeAsStringSync(content);
  });
  return runAudit(dir.path,
      config: AegisConfig(profile: ProfileSet.tryParse('l2+r')!),
      offline: true,
      today: today);
}

RuleResult resultOf(AuditReport r, String id) =>
    r.results.firstWhere((x) => x.meta.id == id,
        orElse: () => throw StateError('$id did not run'));

String describe(RuleResult r) => [
      'status: ${r.status.name}${r.note == null ? '' : ' (${r.note})'}',
      for (final f in r.findings) '${f.file}:${f.line} ${f.message}',
    ].join('\n');

void main() {
  final rules = everyRule();

  test('every rule has an example or a note, not both', () {
    for (final r in rules) {
      final id = r.meta.id;
      expect(examples.containsKey(id) != notes.containsKey(id), isTrue,
          reason: id);
    }
    final ids = rules.map((r) => r.meta.id).toSet();
    expect(examples.keys.where((id) => !ids.contains(id)), isEmpty);
    expect(notes.keys.where((id) => !ids.contains(id)), isEmpty);
  });

  test('notes point at rules that exist and have an example', () {
    for (final MapEntry(key: id, value: note) in notes.entries) {
      if (note.seeAlso case final other?) {
        expect(examples, contains(other), reason: '$id sees $other');
      }
    }
  });

  test('doc/rules is up to date', () {
    final want = pages.generate();
    for (final MapEntry(key: path, value: text) in want.entries) {
      final file = File(p.join(pages.folder, path));
      expect(file.existsSync(), isTrue,
          reason: 'Run: dart run tool/rule_pages.dart');
      // A Windows checkout may turn the line ends into CRLF.
      expect(file.readAsStringSync().replaceAll('\r\n', '\n'), text,
          reason: '$path: run dart run tool/rule_pages.dart');
    }
    expect(pages.orphans(want), isEmpty);
  });

  test('a page is never deleted', () {
    final written = pages.generate();
    for (final id in published) {
      expect(written, contains('$id.md'), reason: id);
      expect(written, contains('ar/$id.md'), reason: id);
    }
  });

  test('a removed rule keeps its page, which says so', () {
    expect(
        pages.retiredPage(
            const RetiredRule(
                id: 'AEG-X99',
                title: Bilingual('Old check', 'فحص قديم'),
                version: '9.0.0',
                replacedBy: 'AEG-D02'),
            'en'),
        allOf(contains('aegis 9.0.0 removed this rule.'),
            contains('[AEG-D02](AEG-D02.md)')));
  });

  test('a page has the rule texts, its links and both languages', () {
    final d08 = rules.firstWhere((r) => r.meta.id == 'AEG-D08').meta;
    final en = pages.page(d08, 'en');
    expect(en, startsWith('# AEG-D08: ${d08.title.en}\n'));
    expect(en, contains(d08.description.en));
    expect(en, contains(d08.fix.en));
    expect(en, contains('[MASVS-STORAGE-2](https://mas.owasp.org/MASVS/'));
    expect(en, contains('### ❌ Reported'));
    expect(en, contains('// aegis:ignore AEG-D08 until:2027-06-30'));
    expect(en, contains('[العربي](ar/AEG-D08.md)'));
    final ar = pages.page(d08, 'ar');
    expect(ar, contains(d08.description.ar));
    expect(ar, contains('[English](../AEG-D08.md)'));
  });

  test('a tag in a rule text is shown, not hidden as HTML', () {
    expect(pages.md('Keep <certificates src="user"/> in `<debug-overrides>`'),
        'Keep &lt;certificates src="user"/> in `<debug-overrides>`');
    final a04 = rules.firstWhere((r) => r.meta.id == 'AEG-A04').meta;
    expect(pages.page(a04, 'en'), contains('&lt;debug-overrides>'));
  });

  test('ruleDocUrl links built-in rules only', () {
    expect(ruleDocUrl('AEG-D08'),
        'https://github.com/khaledSayedAbdellah/aegis/blob/main/doc/rules/AEG-D08.md');
    expect(ruleDocUrl('AEG-D08', 'ar'),
        'https://github.com/khaledSayedAbdellah/aegis/blob/main/doc/rules/ar/AEG-D08.md');
    expect(ruleDocUrl('X-HTTP-URL'), isNull);
  });

  group('reports link to the page', () {
    late AuditReport report;
    setUpAll(() async {
      final dir = Directory.systemTemp.createTempSync('aegis_page_links_');
      ({
        'pubspec.yaml':
            'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n',
        'aegis.yaml': '''
custom_rules:
  - id: X-TODO
    title: TODO left in code
    severity: low
    pattern: "TODO"
    files: ["lib/**"]
    message: "A TODO is left."
    fix: Finish it.
''',
        'lib/login.dart': r'''
// TODO: remove
void onLogin(String token) {
  print('login ok, token=$token');
}
''',
      }).forEach((path, content) {
        final f = File(p.join(dir.path, path));
        f.parent.createSync(recursive: true);
        f.writeAsStringSync(content);
      });
      report = await runAudit(dir.path, offline: true, today: today);
      dir.deleteSync(recursive: true);
      expect(report.failed.map((x) => x.meta.id),
          containsAll(['AEG-D08', 'X-TODO']));
    });

    const en =
        'https://github.com/khaledSayedAbdellah/aegis/blob/main/doc/rules/AEG-D08.md';
    const ar =
        'https://github.com/khaledSayedAbdellah/aegis/blob/main/doc/rules/ar/AEG-D08.md';

    test('HTML, in the language of the report', () {
      expect(
          renderHtml(report),
          contains('<a href="$en" style="color:inherit">'
              'More about this rule, with an example</a>'));
      expect(renderHtml(report, lang: 'ar'),
          contains('<a href="$ar" style="color:inherit">'));
      expect(renderHtml(report), isNot(contains('doc/rules/X-TODO')));
    });

    test('Markdown, in the language of the report', () {
      expect(renderMarkdown(report),
          contains('[More about this rule, with an example]($en)'));
      expect(renderMarkdown(report, lang: 'ar'), contains('($ar)'));
      expect(renderMarkdown(report), isNot(contains('doc/rules/X-TODO')));
    });

    test('SARIF helpUri, for built-in rules only', () {
      final rules = ((jsonDecode(renderSarif(report))['runs'] as List).single
          as Map)['tool']['driver']['rules'] as List;
      Map rule(String id) => rules.firstWhere((x) => x['id'] == id) as Map;
      expect(rule('AEG-D08')['helpUri'], en);
      expect(rule('X-TODO').containsKey('helpUri'), isFalse);
    });
  });

  group('examples', () {
    for (final MapEntry(key: id, value: example) in examples.entries) {
      test('$id: the first is reported, the second passes', () async {
        final bad =
            resultOf(await auditFiles({...example.shared, ...example.bad}), id);
        expect(bad.status, RuleStatus.failed, reason: describe(bad));
        if (bad.findings.first.file case final file?) {
          expect(file, example.bad.keys.first,
              reason: 'the page shows the file it reports first');
        }

        final report = await auditFiles({...example.shared, ...example.good});
        final good = resultOf(report, id);
        expect(good.status, RuleStatus.passed, reason: describe(good));
        // The fixed code is not reported by another rule either.
        expect([
          for (final r in report.results)
            for (final f in r.findings)
              if (example.good.containsKey(f.file))
                '${r.meta.id} ${f.file}:${f.line} ${f.message}'
        ], isEmpty);
      });

      if (example.lineComment) {
        test('$id: the comment the page shows hides the finding', () async {
          final project = {...example.shared, ...example.bad};
          final before = resultOf(await auditFiles(project), id);
          final f = before.findings.first;
          expect(f.line, isNotNull, reason: 'no line: set lineComment: false');
          final lines = project[f.file]!.split('\n');
          // As the page says: in XML, above the tag that holds the line.
          final at = xmlExtensions.contains(p.extension(f.file!))
              ? xmlTagStart(lines, f.line!) ?? f.line!
              : f.line!;
          lines.insert(
              at - 1, pages.commentIn(f.file!, pages.ignoreComment(id, 'en')));
          project[f.file!] = lines.join('\n');
          final after = resultOf(await auditFiles(project), id);
          expect(after.findings.length, before.findings.length - 1,
              reason: describe(after));
          // Hidden as an accepted exception, not because the file broke.
          expect(after.ignored.length, before.ignored.length + 1,
              reason: describe(after));
          expect(after.incomplete, isFalse, reason: describe(after));
        });
      }
    }
  });
}
