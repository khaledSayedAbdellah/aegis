import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import 'cli_test.dart' show aegis;

/// `--fail-on` and `--min-score` take what aegis.yaml takes, and the CLI
/// audits one project at a time.
Directory project({String aegisYaml = ''}) {
  final dir = Directory.systemTemp.createTempSync('aegis_cli_gate_');
  addTearDown(() => dir.deleteSync(recursive: true));
  File(p.join(dir.path, 'pubspec.yaml')).writeAsStringSync(
      'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n');
  File(p.join(dir.path, 'aegis.yaml'))
      .writeAsStringSync('profile: l2+r\n$aegisYaml');
  // print(token) is AEG-D08: a finding, so a gate at any severity trips.
  File(p.join(dir.path, 'lib', 'main.dart'))
    ..parent.createSync(recursive: true)
    ..writeAsStringSync(
        "void main(String token) {\n  print('token=\$token');\n}\n");
  return dir;
}

Future<ProcessResult> audit(Directory dir, List<String> args) => aegis([
      dir.path,
      '--offline',
      '--no-pub-get',
      '-f',
      'json',
      '-o',
      p.join(dir.path, 'out', 'report'),
      ...args
    ]);

void main() {
  group('writing', writeErrors);

  test('--fail-on info fails on any finding', () async {
    final r = await audit(project(), ['--fail-on', 'info']);
    expect(r.exitCode, 1, reason: '${r.stdout}${r.stderr}');
    expect(r.stderr, contains('at or above "info"'));
  });

  test('--fail-on none turns off fail_on of aegis.yaml', () async {
    final dir = project(aegisYaml: 'fail_on: info\n');
    expect((await audit(dir, [])).exitCode, 1);
    final r = await audit(dir, ['--fail-on', 'none']);
    expect(r.exitCode, 0, reason: '${r.stdout}${r.stderr}');
  });

  test('--min-score none turns off min_score of aegis.yaml', () async {
    final dir = project(aegisYaml: 'min_score: 100\n');
    expect((await audit(dir, [])).exitCode, 1);
    final r = await audit(dir, ['--min-score', 'none']);
    expect(r.exitCode, 0, reason: '${r.stdout}${r.stderr}');
  });

  test('--min-score outside 0 to 100 is a usage error', () async {
    final dir = project();
    for (final value in ['150', '101', '-5', '7.5', 'abc']) {
      final r = await audit(dir, ['--min-score=$value']);
      expect(r.exitCode, 2, reason: value);
      expect(r.stderr, contains('0 to 100'), reason: value);
    }
    for (final value in ['0', '100']) {
      final r = await audit(dir, ['--min-score=$value']);
      expect(r.exitCode, isNot(2), reason: value);
    }
    // Seven runs of the CLI: slower than 30 seconds on Windows.
  }, timeout: const Timeout(Duration(minutes: 3)));

  test('two project paths are a usage error, not an audit of the first',
      () async {
    final a = project(), b = project();
    final r = await aegis([a.path, b.path, '--offline']);
    expect(r.exitCode, 2, reason: '${r.stdout}${r.stderr}');
    expect(r.stderr, contains('one project'));
    expect(r.stdout, isNot(contains('Security score')));
  });
}

void writeErrors() {
  test('a report that cannot be written is a clear usage error', () async {
    final dir = project();
    // A file where the folder of the report should be.
    final blocker = File(p.join(dir.path, 'blocker'))..writeAsStringSync('x');
    for (final format in ['json', 'sarif', 'md', 'html']) {
      final r = await aegis([
        dir.path,
        '--offline',
        '--no-pub-get',
        '-f',
        format,
        '-o',
        p.join(blocker.path, 'report')
      ]);
      expect(r.exitCode, 2, reason: '$format: ${r.stderr}');
      expect(r.stderr, contains('Could not write'), reason: format);
      expect(r.stderr, isNot(contains('#0 ')), reason: 'no stack trace');
    }
  }, timeout: const Timeout(Duration(minutes: 3)));

  test('a baseline that cannot be written is a clear usage error', () async {
    final dir = project();
    final blocker = File(p.join(dir.path, 'blocker'))..writeAsStringSync('x');
    final r = await aegis([
      dir.path,
      '--offline',
      '--no-pub-get',
      '--update-baseline',
      '--baseline',
      p.join(blocker.path, 'baseline.json')
    ]);
    expect(r.exitCode, 2, reason: r.stderr);
    expect(r.stderr, contains('Could not write'));
    expect(r.stderr, isNot(contains('#0 ')));
  });
}
