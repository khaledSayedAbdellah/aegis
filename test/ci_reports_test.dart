import 'dart:convert';
import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:aegis/src/ci_path.dart';
import 'package:aegis/src/project.dart';
import 'package:aegis/src/reporters/bitbucket.dart';
import 'package:aegis/src/reporters/gitlab.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import 'cli_test.dart' show aegis, project, put;

/// `-f gitlab` (Code Quality) and `-f bitbucket` (Code Insights).
void main() {
  void write(Directory dir, String path, String text) =>
      put(dir, path, bytes: utf8.encode(text));

  const http = "final u = Uri.parse('http://api.shop.com');\n";

  void git(Directory dir, List<String> args) {
    final r = Process.runSync(
        'git',
        [
          '-c', 'user.name=t', '-c', 'user.email=t@example.com', //
          '-c', 'commit.gpgsign=false', ...args
        ],
        workingDirectory: dir.path);
    expect(r.exitCode, 0, reason: '${r.stderr}');
  }

  List<Map<String, dynamic>> gitlab(AuditReport r, {String prefix = ''}) =>
      (jsonDecode(renderGitlab(r, prefix: prefix)) as List).cast();
  Map<String, dynamic> report(AuditReport r, {bool failing = false}) =>
      jsonDecode(renderBitbucketReport(r, failing: failing))
          as Map<String, dynamic>;
  List<Map<String, dynamic>> annotations(AuditReport r, {String prefix = ''}) =>
      (jsonDecode(renderBitbucketAnnotations(r, prefix: prefix)) as List)
          .cast();

  /// A report with one rule for each severity in [findings].
  AuditReport made(Map<Severity, List<Finding>> findings,
          {RuleStatus extra = RuleStatus.passed}) =>
      AuditReport(
        projectName: 'app',
        root: '.',
        profile: ProfileSet.tryParse('l1')!,
        results: [
          for (final MapEntry(key: severity, value: list) in findings.entries)
            RuleResult(
                meta: meta('X-${severity.name}', severity),
                status: RuleStatus.failed,
                severity: severity,
                findings: list),
          RuleResult(
              meta: meta('X-extra', Severity.low),
              status: extra,
              severity: Severity.low),
        ],
        score: Score(84, const {}),
        coverage: Coverage(const []),
        manual: const [],
        generatedAt: DateTime(2026),
      );
  Finding at(String message, [String? file, int? line]) =>
      Finding(ruleId: 'X', message: message, file: file, line: line);

  group('GitLab', () {
    test('one entry for each finding, as its format asks', () async {
      final dir = project();
      write(dir, 'lib/main.dart', http);
      final r = await runAudit(dir.path, offline: true);
      final found = gitlab(r, prefix: 'apps/one/')
          .singleWhere((x) => x['check_name'] == 'AEG-D02');
      expect(found, {
        'description': 'AEG-D02 Cleartext traffic in code (http://, ws://, '
            'ftp://, MQTT, gRPC): Cleartext URL: http://api.shop.com',
        'check_name': 'AEG-D02',
        'fingerprint': matches(r'^[0-9a-f]{16}$'),
        'severity': 'major',
        'location': {
          'path': 'apps/one/lib/main.dart',
          'lines': {'begin': 1},
        },
      });
    });

    test('every severity has one of its names', () {
      final r = made({
        for (final s in Severity.values) s: [at(s.name, 'a.dart', 1)]
      });
      expect({
        for (final x in gitlab(r)) x['check_name']: x['severity']
      }, {
        'X-critical': 'blocker',
        'X-high': 'critical',
        'X-medium': 'major',
        'X-low': 'minor',
        'X-info': 'info',
      });
    });

    test('equal messages in one file stay separate, and survive moved lines',
        () {
      List<Object?> prints(int first) => [
            for (final x in gitlab(made({
              Severity.high: [
                at('same', 'a.dart', first),
                at('same', 'a.dart', 9)
              ]
            })))
              x['fingerprint']
          ];
      expect(prints(1).toSet(), hasLength(2));
      expect(prints(5), prints(1));
    });

    test('a finding without a file of the repository points at the project',
        () {
      final found = gitlab(
          made({
            Severity.high: [
              at('project'),
              at('in the apk', 'app.apk!/AndroidManifest.xml', 4),
              at('in a package', 'package:other/a.dart', 7),
              at('no line', 'a.dart'),
            ]
          }),
          prefix: 'app/');
      expect([
        for (final x in found) x['location']
      ], [
        for (final path in [
          'app/pubspec.yaml',
          'app/pubspec.yaml',
          'app/pubspec.yaml',
          'app/a.dart'
        ])
          {
            'path': path,
            'lines': {'begin': 1}
          }
      ]);
      expect(found[1]['description'],
          endsWith('in the apk (app.apk!/AndroidManifest.xml:4)'));
    });

    test('accepted findings are left out, unchanged ones are not', () {
      // GitLab shows a finding that is gone from the report as fixed.
      final r = made({
        Severity.high: [
          at('known', 'a.dart', 1)..baselined = true,
          at('elsewhere', 'a.dart', 2)..outsideChange = true,
          at('new', 'a.dart', 3),
        ]
      });
      expect([
        for (final x in gitlab(r)) (x['description'] as String).split(': ').last
      ], [
        'elsewhere',
        'new'
      ]);
    });

    test('nothing found is an empty list', () {
      expect(renderGitlab(made({})), '[]');
    });
  });

  group('Bitbucket', () {
    test('the report has the score, the counts and the result', () {
      final r = made({
        Severity.critical: [at('a')],
        Severity.high: [at('b'), at('c'), at('d')..baselined = true],
        Severity.medium: [at('e')..outsideChange = true],
      }, extra: RuleStatus.incomplete);
      final body = report(r, failing: true);
      expect(body, {
        'title': 'aegis security audit',
        'details': 'Security score 84/100 (${r.score.grade}), provisional. '
            'Findings open: 3. Checks that could not complete: X-extra.',
        'report_type': 'SECURITY',
        'reporter': 'aegis $aegisVersion',
        'result': 'FAILED',
        'data': [
          {
            'title': 'Score',
            'type': 'TEXT',
            'value': '84/100 (${r.score.grade})'
          },
          {'title': 'Critical', 'type': 'NUMBER', 'value': 1},
          {'title': 'High', 'type': 'NUMBER', 'value': 2},
          {'title': 'Medium', 'type': 'NUMBER', 'value': 0},
          {'title': 'Low', 'type': 'NUMBER', 'value': 0},
        ],
      });
      expect(report(r)['result'], 'PASSED');
    });

    test('annotations are the new findings with their place', () {
      final r = made({
        Severity.high: [
          at('here', 'a.dart', 3),
          at('whole file', 'b.dart'),
          at('project'),
          at('in the apk', 'app.apk!/x', 4),
          at('known', 'a.dart', 1)..baselined = true,
          at('elsewhere', 'a.dart', 2)..outsideChange = true,
        ]
      });
      final found = annotations(r, prefix: 'app/');
      expect(found.first, {
        'external_id': matches(r'^aegis-[0-9a-f]{16}-1$'),
        'annotation_type': 'VULNERABILITY',
        'summary': 'X-high title',
        'details': 'here\n\nfix',
        'severity': 'HIGH',
        'path': 'app/a.dart',
        'line': 3,
      });
      expect([
        for (final x in found) (x['path'], x['line'])
      ], [
        ('app/a.dart', 3),
        ('app/b.dart', null),
        (null, null),
        (null, null),
      ]);
      expect(found.last['details'], startsWith('in the apk (app.apk!/x:4)'));
    });

    test('at most 100 annotations, the worst first, each with its own id', () {
      final r = made({
        Severity.low: [
          for (var i = 0; i < 60; i++) at('same', 'a.dart', i + 1)
        ],
        Severity.critical: [
          for (var i = 0; i < 60; i++) at('same', 'a.dart', i + 1)
        ],
      });
      final found = annotations(r);
      expect(found, hasLength(100));
      expect([for (final x in found) x['severity']],
          [for (var i = 0; i < 100; i++) i < 60 ? 'CRITICAL' : 'LOW']);
      expect([for (final x in found.take(60)) x['line']],
          [for (var i = 1; i <= 60; i++) i]);
      expect({for (final x in found) x['external_id']}, hasLength(100));
      expect(report(r)['details'], contains('The first 100 are annotated'));
    });

    test('the order is by finding, not by rule', () {
      final r = made({
        Severity.critical: [
          at('a', 'a.dart', 1),
          Finding(
              ruleId: 'X',
              message: 'b',
              file: 'a.dart',
              line: 2,
              severity: Severity.low),
        ],
        Severity.high: [at('c', 'a.dart', 3)],
      });
      expect([for (final x in annotations(r)) x['line']], [1, 3, 2]);
    });

    test('long text is cut to what Bitbucket takes', () {
      final found = annotations(made({
        Severity.high: [at('x' * 5000, 'a.dart', 1)]
      }));
      expect(found.single['details'], hasLength(2000));
    });

    test('nothing found is an empty list', () {
      expect(renderBitbucketAnnotations(made({})), '[]');
    });
  });

  test('the command writes the files, with paths from the repository',
      () async {
    final root = project();
    final app = Directory(p.join(root.path, 'apps', 'one'))
      ..createSync(recursive: true);
    write(app, 'pubspec.yaml', 'name: one\n');
    write(app, 'lib/main.dart', http);
    git(root, ['init', '-q']);
    expect(repositoryPrefix(app.path), 'apps/one/');
    expect(repositoryPrefix(root.path), '');
    expect(repositoryPrefix(Directory.systemTemp.path), '');

    final out = p.join(root.path, 'out', 'aegis');
    final r = await aegis([
      app.path, '--offline', '-f', 'gitlab,bitbucket', '-o', out, //
      '--fail-on', 'medium',
    ]);
    expect(r.exitCode, 1, reason: '${r.stderr}');
    expect({
      for (final f in Directory(p.dirname(out)).listSync()) p.basename(f.path)
    }, {
      'aegis.gitlab.json',
      'aegis.bitbucket-report.json',
      'aegis.bitbucket-annotations.json'
    });
    Object? read(String name) =>
        jsonDecode(File('$out.$name').readAsStringSync());
    expect([for (final x in read('gitlab.json') as List) x['location']['path']],
        contains('apps/one/lib/main.dart'));
    expect(
        [for (final x in read('bitbucket-annotations.json') as List) x['path']],
        contains('apps/one/lib/main.dart'));
    expect((read('bitbucket-report.json') as Map)['result'], 'FAILED');
  });

  test('build commands are read from bitbucket-pipelines.yml', () {
    final dir = project();
    write(dir, 'bitbucket-pipelines.yml', 'script: flutter build apk\n');
    expect(Project.load(dir.path).buildScripts.map((f) => f.path),
        contains('bitbucket-pipelines.yml'));
  });
}

RuleMeta meta(String id, Severity severity) => RuleMeta(
      id: id,
      title: Bilingual('title', 'title'),
      description: Bilingual('description', 'description'),
      fix: Bilingual('fix', 'fix'),
      severity: severity,
      masvs: const [],
      profiles: const {MasProfile.l1},
    );
