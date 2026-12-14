import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:aegis/src/project.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import 'cli_test.dart' show aegis, project;

/// What the report formats and build scripts did before the GitLab and
/// Bitbucket formats were added.
void main() {
  test('each format writes its own file, and azure only prints', () async {
    final dir = project();
    File(p.join(dir.path, 'lib', 'main.dart'))
        .writeAsStringSync("final u = Uri.parse('http://api.shop.com');\n");
    final out = p.join(dir.path, 'out', 'report');
    final r = await aegis([
      dir.path,
      '--offline',
      '-f',
      'console,json,sarif,md,html,azure',
      '-o',
      out,
    ]);
    expect(r.exitCode, 0, reason: '${r.stderr}');
    expect(
        Directory(p.dirname(out))
            .listSync()
            .map((f) => p.basename(f.path))
            .toSet(),
        {'report.json', 'report.sarif', 'report.md', 'report.html'});
    expect('${r.stdout}', contains('Security score:'));
    expect('${r.stdout}', contains('##vso[task.logissue type='));
  });

  test('console is the default and writes no file', () async {
    final dir = project();
    final r = await aegis([dir.path, '--offline']);
    expect(r.exitCode, 0);
    expect('${r.stdout}', isNot(contains('Report: ')));
    expect('${r.stdout}', isNot(contains('##vso')));
  });

  test('azure annotates new findings and marks the step', () async {
    final dir = project();
    File(p.join(dir.path, 'lib', 'main.dart'))
        .writeAsStringSync("final u = Uri.parse('http://api.shop.com');\n");
    final report = await runAudit(dir.path, offline: true);
    final lines = renderAzure(report, failOn: Severity.medium).split('\n');
    expect(
        lines,
        contains('##vso[task.logissue type=error;code=AEG-D02;'
            'sourcepath=lib/main.dart;linenumber=1;]aegis AEG-D02 [medium] '
            'Cleartext traffic in code (http://, ws://, ftp://, MQTT, gRPC): '
            'Cleartext URL: http://api.shop.com'));
    expect(lines.where((l) => l.startsWith('##vso[task.complete')), isNotEmpty);
    expect(renderAzure(report, failing: true),
        isNot(contains('##vso[task.complete')));
  });

  test('build commands are read from these CI files', () {
    const files = [
      'codemagic.yaml',
      'bitrise.yml',
      'azure-pipelines.yml',
      '.gitlab-ci.yml',
      'Jenkinsfile',
    ];
    final dir = project();
    for (final f in files) {
      File(p.join(dir.path, f))
          .writeAsStringSync('script: flutter build apk\n');
    }
    final scripts =
        Project.load(dir.path).buildScripts.map((f) => f.path).toList();
    expect(scripts, containsAll(files));
  });
}
