import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:aegis/aegis.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

/// Dart files and how they are encoded.
const _secret = "const apiSecret = 'q8Zr3vK1sBn7Lp2x';\n";

Directory project(Map<String, List<int>> files, {String yaml = ''}) {
  final dir = Directory.systemTemp.createTempSync('aegis_encoding_');
  addTearDown(() => dir.deleteSync(recursive: true));
  ({
    'pubspec.yaml':
        utf8.encode('name: app\ndependencies:\n  flutter:\n    sdk: flutter\n'),
    'aegis.yaml': utf8.encode('profile: l2+r\n$yaml'),
    ...files,
  }).forEach((path, bytes) {
    File(p.join(dir.path, path))
      ..parent.createSync(recursive: true)
      ..writeAsBytesSync(bytes);
  });
  return dir;
}

Future<AuditReport> audit(Map<String, List<int>> files, {String yaml = ''}) =>
    runAudit(project(files, yaml: yaml).path, offline: true);

RuleResult result(AuditReport r, String id) =>
    r.results.firstWhere((x) => x.meta.id == id);

List<String> secrets(AuditReport r) =>
    [for (final f in result(r, 'AEG-D01').findings) '${f.file}:${f.line}'];

void main() {
  // Written against 2.2.0: they must keep passing unchanged.
  group('UTF-8', () {
    test('plain, with a byte order mark, with CRLF and with Arabic', () async {
      final r = await audit({
        'lib/a.dart': utf8.encode(_secret),
        'lib/b.dart': [0xEF, 0xBB, 0xBF, ...utf8.encode(_secret)],
        'lib/c.dart': utf8.encode('// one\r\n\r\n$_secret'),
        'lib/d.dart': utf8.encode('// تعليق بالعربي 🔑\n$_secret'),
      });
      expect(secrets(r),
          ['lib/a.dart:1', 'lib/b.dart:1', 'lib/c.dart:3', 'lib/d.dart:2']);
      expect(result(r, 'AEG-S01').status, RuleStatus.notApplicable);
      expect(result(r, 'AEG-D01').incomplete, isFalse);
    });
  });

  // `é` saved as Latin-1 or Windows-1252: one byte, 0xE9. The compiler takes
  // the file, so it ships.
  group('a byte that is not UTF-8', () {
    List<int> latin(String text) => latin1.encode(text);

    test('leaves the file in the audit, line numbers included', () async {
      final r = await audit({
        'lib/comment.dart': latin('// Créé par Zoé\n$_secret'),
        'lib/line_end.dart': latin('// café\n// é\r\n$_secret'),
        'lib/string.dart': latin("const title = 'café';\n$_secret"),
        'lib/quote.dart': latin("const a = 'é';\nconst b = \"é\";\n$_secret"),
        'lib/block.dart': latin('/* é */\n/*\n é*/\n$_secret'),
      });
      expect(secrets(r), [
        'lib/block.dart:4',
        'lib/comment.dart:2',
        'lib/line_end.dart:3',
        'lib/quote.dart:3',
        'lib/string.dart:2',
      ]);
      expect(result(r, 'AEG-S01').status, RuleStatus.notApplicable);
      expect(r.complete, isTrue);
    });

    test('gives the findings of the same file in UTF-8', () async {
      const code = """
// Connexion sécurisée, vérifiée à l'écran
import 'package:dio/dio.dart';
const apiSecret = 'q8Zr3vK1sBn7Lp2x';
const baseUrl = 'http://api.acme-shop.com/v1';
void login(String token) {
  print('réponse \$token');
}
""";
      List<String> all(AuditReport r) => [
            for (final x in r.results)
              for (final f in x.findings) '${f.ruleId} ${f.file}:${f.line}'
          ];
      final utf = await audit({'lib/a.dart': utf8.encode(code)});
      final old = await audit({'lib/a.dart': latin(code)});
      expect(all(utf), contains('AEG-D08 lib/a.dart:6'));
      expect(all(old), all(utf));
      expect(old.score.value, utf.score.value);
    });

    test('a generated file, and its ignore comments', () async {
      final r = await audit({
        'lib/env.g.dart': latin('// généré\n$_secret'),
        'lib/other.g.dart':
            latin('// généré\n// aegis:ignore AEG-D01\n$_secret'),
      });
      expect(secrets(r), ['lib/env.g.dart:2']);
      expect(result(r, 'AEG-D01').suppressed, 1);
    });

    test('a path package', () async {
      final r = await audit({
        'pubspec.yaml': utf8.encode('name: app\ndependencies:\n'
            '  flutter:\n    sdk: flutter\n  core:\n    path: core\n'),
        'pubspec.lock': utf8.encode('packages:\n  core:\n'
            '    dependency: "direct main"\n    source: path\n    version: "1.0.0"\n'),
        '.dart_tool/package_config.json': utf8.encode(jsonEncode({
          'configVersion': 2,
          'packages': [
            {'name': 'core', 'rootUri': '../core', 'packageUri': 'lib/'}
          ],
        })),
        'core/lib/core.dart': latin('// clé\n$_secret'),
      });
      expect(secrets(r), ['package:core/core.dart:2']);
    });

    test('--changed-since, when the changed line has one', () async {
      final dir = project({'lib/a.dart': utf8.encode('// a\n')});
      void git(List<String> args) {
        final r = Process.runSync(
            'git',
            [
              '-c', 'user.name=aegis', '-c', 'user.email=aegis@example.com', //
              '-c', 'commit.gpgsign=false', ...args,
            ],
            workingDirectory: dir.path);
        expect(r.exitCode, 0, reason: '${r.stderr}');
      }

      git(['init', '-q']);
      git(['add', '.']);
      git(['commit', '-q', '-m', 'first']);
      File(p.join(dir.path, 'lib', 'a.dart'))
          .writeAsBytesSync(latin('// a\n// modifié\n$_secret'));
      final changed = ChangedLines.load(dir.path, 'HEAD');
      expect(changed.files['lib/a.dart'], {2, 3});
      final r = await runAudit(dir.path, offline: true, changed: changed);
      expect(result(r, 'AEG-D01').newFindings.map((f) => f.line), [3]);
    });

    test('a custom rule with a pattern', () async {
      final r = await audit({
        'lib/a.dart': latin('// clé\nfinal x = legacyCall();\n'),
        'assets/data.bin': [0xFF, 0xD8, ...latin('legacyCall()')],
      }, yaml: """
custom_rules:
  - id: X-LEGACY
    title: Legacy call
    severity: low
    files: ["lib/**", "assets/**"]
    pattern: "legacyCall"
    message: "Legacy call."
    fix: Remove it.
""");
      expect([
        for (final f in result(r, 'X-LEGACY').findings) '${f.file}:${f.line}'
      ], [
        'lib/a.dart:2'
      ]);
    });
  });

  // The compiler refuses it ("Unable to decode bytes as UTF-8").
  group('UTF-16', () {
    List<int> utf16(String text, {bool big = false}) => [
          ...big ? [0xFE, 0xFF] : [0xFF, 0xFE],
          for (final c in text.codeUnits)
            ...big ? [c >> 8, c & 0xFF] : [c & 0xFF, c >> 8],
        ];

    test('is named in the report, which is not complete', () async {
      final r = await audit({
        'lib/a.dart': utf8.encode(_secret),
        'lib/little.dart': utf16(_secret),
        'lib/big.dart': utf16(_secret, big: true),
        'lib/env.g.dart': utf16(_secret),
      });
      // The rest of the project is still audited.
      expect(secrets(r), ['lib/a.dart:1']);
      expect(result(r, 'AEG-S01').status, RuleStatus.incomplete);
      expect(r.complete, isFalse);
      final inventory =
          r.securityEvidence.singleWhere((e) => e.ruleId == 'AEG-S01');
      expect(
          inventory.data['unreadableOrLimitedInputs'],
          unorderedEquals(
              ['lib/little.dart', 'lib/big.dart', 'lib/env.g.dart']));
      for (final text in [inventory.detail.en, inventory.detail.ar]) {
        expect(text, contains('lib/little.dart'));
        expect(text, contains('lib/big.dart'));
        expect(text, contains('lib/env.g.dart'));
      }
      // Rules about Kotlin, Swift and settings keep their verdict.
      expect([for (final x in r.incomplete) x.meta.id], ['AEG-S01']);
    });

    test('an excluded file is not a gap', () async {
      final r = await audit(
          {'lib/a.dart': utf8.encode(_secret), 'lib/old/b.dart': utf16('x')},
          yaml: 'exclude: ["lib/old/**"]\n');
      expect(result(r, 'AEG-S01').status, RuleStatus.notApplicable);
      expect(r.complete, isTrue);
    });
  });

  test('a file that cannot be opened is named in the report', () async {
    final dir = project({
      'lib/a.dart': utf8.encode(_secret),
      'lib/locked.dart': utf8.encode(_secret),
    });
    final locked = p.join(dir.path, 'lib', 'locked.dart');
    Process.runSync('chmod', ['000', locked]);
    addTearDown(() => Process.runSync('chmod', ['644', locked]));
    if (Process.runSync('cat', [locked]).exitCode == 0) {
      markTestSkipped('root can read every file');
      return;
    }
    final r = await runAudit(dir.path, offline: true);
    expect(secrets(r), ['lib/a.dart:1']);
    expect(result(r, 'AEG-S01').status, RuleStatus.incomplete);
    expect(r.complete, isFalse);
  }, testOn: '!windows');

  test('any bytes at all: no crash, and never silent', () async {
    final random = Random(7);
    final files = <String, List<int>>{
      for (var i = 0; i < 60; i++)
        'lib/f$i.dart': [
          for (var j = 0; j < 400; j++)
            random.nextInt(4) == 0
                ? random.nextInt(256)
                : _secret.codeUnitAt(random.nextInt(_secret.length)),
        ],
    };
    final r = await audit(files);
    expect([for (final x in r.incomplete) x.meta.id], isEmpty);
    expect(
        r.securityEvidence
            .singleWhere((e) => e.ruleId == 'AEG-S01')
            .data['inspectedFilesByExtension'],
        {'.dart': 60});
  });
}
