import 'package:aegis/aegis.dart';
import 'package:aegis/src/project.dart';
import 'package:aegis/src/rules/protection_rules.dart';
import 'package:test/test.dart';

import 'rules_test.dart' show audit, manifestHeader;

/// What the HTML report and the build command reader did before `aegis fix`.
void main() {
  Future<AuditReport> broken() => audit({
        'lib/a.dart': "final u = Uri.parse('http://api.shop.com');\n",
        'android/app/src/main/AndroidManifest.xml':
            '$manifestHeader<application android:allowBackup="true"/></manifest>',
      });

  /// The card of rule [id] in [html].
  String card(String html, String id) => html
      .split('<details ')
      .skip(1)
      .map((c) => c.split('</details>').first)
      .singleWhere((c) => c.contains('<code>$id</code></summary>'));

  test('each failed rule has a card with its place, reason and fix', () async {
    final report = await broken();
    for (final lang in ['en', 'ar']) {
      final html = renderHtml(report, lang: lang);
      for (final r in report.failed) {
        final c = card(html, r.meta.id);
        for (final f in r.findings) {
          expect(c, contains(f.location));
        }
        expect(c, contains('<p class="fix"><b>'));
      }
      expect(card(html, 'AEG-A02'),
          contains('android/app/src/main/AndroidManifest.xml:1'));
    }
  });

  test('code reads left to right in the Arabic report, Arabic text does not',
      () async {
    final html = renderHtml(await broken(), lang: 'ar');
    expect(html, contains('<html lang="ar" dir="rtl">'));
    // Paths, rule ids and commands: always left to right, apart from the
    // Arabic around them, so `lib/a.dart:1` and `;` stay where they are.
    expect(
        html,
        contains('code{font-size:12.5px;color:var(--muted);'
            'direction:ltr;unicode-bidi:isolate}'));
    // Snippets take the direction of each line's first letter: code reads
    // left to right, the probe's Arabic evidence right to left.
    expect(html, contains('pre{unicode-bidi:plaintext;text-align:start}'));
  });

  test('the report loads nothing from outside', () async {
    final report = await broken();
    for (final compact in [false, true]) {
      final html = renderHtml(report, compact: compact);
      expect(html, isNot(matches(RegExp(r'<(link|img|iframe)\b'))));
      expect(html, isNot(matches(RegExp(r'\ssrc\s*='))));
      expect(html, isNot(contains('@import')));
      expect(html, isNot(contains('fetch(')));
    }
  });

  test('the PDF version leaves the passed and manual checks out', () async {
    final html = renderHtml(await broken(), compact: true);
    expect(html, contains('<code>AEG-A02</code></summary>'));
    expect(html, isNot(contains('<h2>✓')));
    expect(html, isNot(contains('<h2>?')));
    expect(html, isNot(contains('<button')));
    expect(html, isNot(contains('<script')));
  });

  test('build commands keep their text and line, whatever surrounds them', () {
    List<String> read(String path, String text) => [
          for (final c in releaseBuildCommands(ProjectFile(path, text)))
            '${c.line} ${c.command}'
        ];
    expect(
        read(
            'a.sh',
            'set -e\r\n'
                'flutter build apk --release > log.txt 2>&1\r\n'
                'OUT=\$(flutter build ios --no-codesign)\r\n'),
        [
          '2 flutter build apk --release > log.txt 2>&1',
          r'3 flutter build ios --no-codesign)',
        ]);
    expect(read('a.yml', 'run: "flutter build apk"\nother: flutter build web'),
        ['1 flutter build apk']);
    expect(
        read('a.sh', 'flutter build apk \\\n  --flavor prod \\\n  --release'),
        ['1 flutter build apk     --flavor prod     --release']);
  });
}
