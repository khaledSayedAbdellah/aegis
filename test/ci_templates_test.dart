@TestOn('!windows')
library;

import 'dart:convert';
import 'dart:io';

import 'package:aegis/src/cli/arguments.dart';
import 'package:aegis/src/version.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';
import 'package:yaml/yaml.dart';

/// Runs the scripts of the CI templates in ci/ with a `dart` and a `curl`
/// that only write down how they were called.
void main() {
  late Directory work;
  late Directory repo;

  setUp(() {
    work = Directory.systemTemp.createTempSync('aegis_ci_templates_');
    addTearDown(() => work.deleteSync(recursive: true));
    final bin = Directory(p.join(work.path, 'bin'))..createSync();
    void tool(String name, String script) {
      final f = File(p.join(bin.path, name))..writeAsStringSync(script);
      Process.runSync('chmod', ['+x', f.path]);
    }

    tool('dart', r'''
#!/bin/sh
echo "dart $*" >> "$LOG"
[ "$3" = run ] || exit "${FAKE_INSTALL:-0}"
[ "$5" = --version ] && exit 0
shift 4
out=
for a in "$@"; do
  printf '%s\n' "$a" >> "$ARGS"
  [ "$last" = --output ] && out="$a"
  last="$a"
done
if [ -n "$FAKE_ANNOTATIONS" ]; then
  mkdir -p "$(dirname "$out")"
  echo '{}' > "$out.bitbucket-report.json"
  printf '%s' "$FAKE_ANNOTATIONS" > "$out.bitbucket-annotations.json"
fi
exit "${FAKE_CODE:-0}"
''');
    tool('curl', r'''
#!/bin/sh
echo "curl $*" >> "$LOG"
for a in "$@"; do [ "$a" = "$FAKE_REFUSE" ] && exit 22; done
exit 0
''');
    repo = Directory(p.join(work.path, 'repo'))..createSync();
  });

  /// Runs [script] in the repository and returns its exit code.
  int run(String script, Map<String, String> env, {String shell = 'sh'}) {
    for (final f in ['args', 'log']) {
      File(p.join(work.path, f)).writeAsStringSync('');
    }
    final r = Process.runSync(shell, ['-e', '-c', script],
        workingDirectory: repo.path,
        includeParentEnvironment: false,
        environment: {
          'PATH': '${p.join(work.path, 'bin')}:${Platform.environment['PATH']}',
          'HOME': work.path,
          'ARGS': p.join(work.path, 'args'),
          'LOG': p.join(work.path, 'log'),
          ...env,
        });
    printOnFailure('${r.stdout}${r.stderr}');
    return r.exitCode;
  }

  List<String> lines(String file) => const LineSplitter()
      .convert(File(p.join(work.path, file)).readAsStringSync());

  /// The arguments aegis got, after checking that it knows them.
  List<String> aegisArgs() {
    final args = lines('args');
    expect(() => auditParser().parse(args), returnsNormally,
        reason: args.join(' '));
    return args;
  }

  String git(List<String> args) {
    final r = Process.runSync(
        'git',
        [
          '-c', 'user.name=t', '-c', 'user.email=t@example.com', //
          '-c', 'commit.gpgsign=false', ...args
        ],
        workingDirectory: repo.path);
    expect(r.exitCode, 0, reason: '${r.stderr}');
    return (r.stdout as String).trim();
  }

  // ---- GitLab -----------------------------------------------------------

  final gitlab = File('ci/gitlab/aegis.yml').readAsStringSync();

  /// The job of the GitLab template, with [inputs] filled in as GitLab does.
  (YamlMap, Map<String, String>) gitlabJob([Map<String, String>? inputs]) {
    final parts = gitlab.split(RegExp(r'^---$', multiLine: true));
    final declared =
        (loadYaml(parts.first) as YamlMap)['spec']['inputs'] as YamlMap;
    for (final name in inputs?.keys ?? const <String>[]) {
      expect(declared, contains(name));
    }
    final body = parts.last.replaceAllMapped(
        RegExp(r'\$\[\[ inputs\.([a-z-]+) \]\]'),
        (m) => inputs?[m[1]] ?? '${declared[m[1]]['default']}');
    expect(body, isNot(contains(r'$[[')));
    final job = (loadYaml(body) as YamlMap).values.single as YamlMap;
    return (
      job,
      {
        'CI_PROJECT_DIR': repo.path,
        for (final e in (job['variables'] as YamlMap).entries)
          '${e.key}': '${e.value}'
      }
    );
  }

  String script(YamlMap job) => (job['script'] as YamlList).join('\n');

  // ---- Bitbucket --------------------------------------------------------

  final bitbucket =
      loadYaml(File('ci/bitbucket/bitbucket-pipelines.yml').readAsStringSync())
          as YamlMap;
  final bitbucketStep = bitbucket['definitions']['steps'][0]['step'] as YamlMap;
  const bitbucketEnv = {
    'BITBUCKET_REPO_FULL_NAME': 'team/app',
    'BITBUCKET_COMMIT': 'abc123',
  };

  /// The step's script with some of its settings changed.
  String bitbucketScript([Map<String, String> settings = const {}]) {
    final items = [...(bitbucketStep['script'] as YamlList).cast<String>()];
    for (final MapEntry(:key, :value) in settings.entries) {
      final i = items.indexWhere((x) => x.startsWith('export $key='));
      expect(i, isNot(-1), reason: key);
      items[i] = "export $key='$value'";
    }
    return items.join('\n');
  }

  // ---- Codemagic --------------------------------------------------------

  final codemagicText = File('ci/codemagic/codemagic.yaml').readAsStringSync();
  final codemagic =
      (loadYaml(codemagicText) as YamlMap)['workflows']['aegis'] as YamlMap;
  final codemagicScript = codemagic['scripts'][0]['script'] as String;
  final codemagicEnv = {
    for (final e in (codemagic['environment']['vars'] as YamlMap).entries)
      '${e.key}': '${e.value}'
  };

  // ---- Azure ------------------------------------------------------------

  final azure = loadYaml(File('ci/azure-pipelines/aegis-steps.yml')
          .readAsStringSync()
          // Template expressions as keys; YAML reads them as a map otherwise.
          .replaceAll(
              RegExp(r'^- \$\{\{ if .*\}\}:$', multiLine: true), '- when:'))
      as YamlMap;
  Map<String, String> azureEnv(int step, Map<String, String> parameters) {
    final defaults = {
      for (final x in azure['parameters'] as YamlList)
        '${x['name']}': '${x['default'] ?? ''}'
    };
    for (final name in parameters.keys) {
      expect(defaults, contains(name));
    }
    return {
      for (final e in (azure['steps'][step]['env'] as YamlMap).entries)
        '${e.key}': '${e.value}'.replaceAllMapped(
            RegExp(r'\$\{\{ parameters\.(\w+) \}\}'),
            (m) => parameters[m[1]] ?? defaults[m[1]]!)
    };
  }

  const formats = 'console,html,md,json,sarif';

  group('with no settings', () {
    test('GitLab', () {
      for (final shell in ['sh', 'bash']) {
        final (job, env) = gitlabJob();
        expect(run(script(job), env, shell: shell), 0);
        expect(aegisArgs(), [
          '.', '--format', '$formats,gitlab', '--output',
          'aegis-report/aegis', //
          '--lang', 'en', '--no-color', '--fail-on', 'high',
        ]);
        expect(lines('log').first, 'dart pub global activate aegis');
      }
    });

    test('Bitbucket', () {
      for (final shell in ['sh', 'bash']) {
        expect(run(bitbucketScript(), bitbucketEnv, shell: shell), 0);
        expect(aegisArgs(), [
          '.', '--format', '$formats,bitbucket', '--output', //
          'aegis-report/aegis', '--lang', 'en', '--no-color', '--fail-on',
          'high',
        ]);
        expect(lines('log').first,
            matches(r'^dart pub global activate aegis \d+\.\d+\.\d+$'));
      }
    });

    test('Codemagic', () {
      const expected = [
        '.', '--format', formats, '--output', 'aegis-report/aegis', //
        '--lang', 'en', '--no-color', '--fail-on', 'high',
      ];
      expect(run(codemagicScript, codemagicEnv), 0);
      expect(aegisArgs(), expected);
      expect(lines('log').first,
          matches(r'^dart pub global activate aegis \d+\.\d+\.\d+$'));
      // The script also works in a workflow without the settings.
      expect(run(codemagicScript, const {}), 0);
      expect(aegisArgs(), expected);
      expect(lines('log').first, 'dart pub global activate aegis');
    });

    test('Azure', () {
      expect(
          run(azure['steps'][0]['bash'] as String,
              azureEnv(0, {'aegisVersion': '1.2.3'}),
              shell: 'bash'),
          0);
      expect(lines('log'), [
        'dart pub global activate aegis 1.2.3',
        'dart pub global run aegis --version'
      ]);
      final out = p.join(work.path, 'out');
      expect(
          run(azure['steps'][1]['bash'] as String,
              azureEnv(1, {'projectDir': repo.path, 'outputDir': out}),
              shell: 'bash'),
          0);
      expect(aegisArgs(), [
        repo.path, '--format', 'console,azure,html,md,json,sarif',
        '--output', //
        '$out/aegis-report', '--lang', 'en', '--no-color', '--fail-on', 'high',
      ]);
    });
  });

  group('every setting becomes its option', () {
    // In the order the scripts add them.
    const options = [
      '--profile', 'l2', '--apk', 'a b.apk', '--ipa', 'a.ipa', //
      '--min-score', '70', '--baseline', 'b.json', '--strict', '--offline',
    ];
    const settings = {
      'AEGIS_PROJECT': 'apps/one',
      'AEGIS_VERSION': '1.2.3',
      'AEGIS_PROFILE': 'l2',
      'AEGIS_APK': 'a b.apk',
      'AEGIS_IPA': 'a.ipa',
      'AEGIS_LANG': 'ar',
      'AEGIS_FAIL_ON': 'config',
      'AEGIS_MIN_SCORE': '70',
      'AEGIS_BASELINE': 'b.json',
      'AEGIS_STRICT': 'true',
      'AEGIS_OFFLINE': 'true',
      'AEGIS_OUT': 'reports',
    };
    void check() {
      final args = aegisArgs();
      expect(args.first, 'apps/one');
      expect(args.sublist(3), [
        '--output', 'reports/aegis', '--lang', 'ar', '--no-color', //
        ...options
      ]);
      expect(lines('log').first, 'dart pub global activate aegis 1.2.3');
    }

    test('GitLab', () {
      final (job, env) = gitlabJob({
        'project-dir': 'apps/one',
        'version': '1.2.3',
        'profile': 'l2',
        'apk': 'a b.apk',
        'ipa': 'a.ipa',
        'lang': 'ar',
        'fail-on': 'config',
        'min-score': '70',
        'baseline': 'b.json',
        'strict': 'true',
        'offline': 'true',
        'output-dir': 'reports',
      });
      expect(run(script(job), env), 0);
      check();
      expect(job['artifacts']['paths'], ['reports/']);
      expect(job['artifacts']['reports']['codequality'],
          'reports/aegis.gitlab.json');
    });

    test('Bitbucket', () {
      expect(run(bitbucketScript(settings), bitbucketEnv), 0);
      check();
    });

    test('Codemagic', () {
      expect(run(codemagicScript, settings), 0);
      check();
      for (final name in [...settings.keys, 'AEGIS_CHANGED_ONLY']) {
        expect(codemagicText,
            matches(RegExp('^    (# )?$name: ', multiLine: true)),
            reason: 'the file should list $name');
      }
    });
  });

  test('the exit code of aegis is the exit code of the job', () {
    final (job, env) = gitlabJob();
    for (final code in [1, 2]) {
      final fake = {'FAKE_CODE': '$code'};
      expect(run(script(job), {...env, ...fake}), code);
      expect(run(codemagicScript, {...codemagicEnv, ...fake}), code);
      for (final annotations in ['', '[]', '[{}]']) {
        expect(
            run(bitbucketScript(),
                {...bitbucketEnv, ...fake, 'FAKE_ANNOTATIONS': annotations}),
            code);
      }
    }
  });

  test('an install that fails fails the job, and nothing is audited', () {
    const fake = {'FAKE_INSTALL': '65'};
    final (job, env) = gitlabJob();
    expect(run(script(job), {...env, ...fake}), 65);
    expect(lines('args'), isEmpty);
    expect(run(bitbucketScript(), {...bitbucketEnv, ...fake}), 65);
    expect(lines('args'), isEmpty);
    // Codemagic runs a script with a shebang as it is, without `-e`.
    final file = File(p.join(work.path, 'codemagic.sh'))
      ..writeAsStringSync(codemagicScript);
    expect(codemagicScript, startsWith('#!/bin/sh\n'));
    expect(run('sh ${file.path}', fake), 65);
    expect(lines('args'), isEmpty);
  });

  group('only the changed lines', () {
    late String base;

    setUp(() {
      git(['init', '-q', '-b', 'main']);
      git(['commit', '-q', '--allow-empty', '-m', 'base']);
      base = git(['rev-parse', 'HEAD']);
      git(['commit', '-q', '--allow-empty', '-m', 'change']);
    });

    test('GitLab compares with the base of the merge request', () {
      final (job, env) = gitlabJob({'changed-only': 'true'});
      expect(run(script(job), {...env, 'CI_MERGE_REQUEST_DIFF_BASE_SHA': base}),
          0);
      expect(aegisArgs().sublist(10), ['--changed-since', base]);
      expect(run(script(job), env), 0);
      expect(aegisArgs(), isNot(contains('--changed-since')));
    });

    test('Bitbucket compares with the destination of the pull request', () {
      final changed = bitbucketScript({'AEGIS_CHANGED_ONLY': 'true'});
      expect(
          run(changed,
              {...bitbucketEnv, 'BITBUCKET_PR_DESTINATION_COMMIT': base}),
          0);
      expect(aegisArgs().sublist(10), ['--changed-since', base]);
      expect(run(changed, bitbucketEnv), 0);
      expect(aegisArgs(), isNot(contains('--changed-since')));
    });

    test('Codemagic compares with the destination branch', () {
      final changed = {...codemagicEnv, 'AEGIS_CHANGED_ONLY': 'true'};
      expect(run(codemagicScript, {...changed, 'CM_PULL_REQUEST_DEST': 'main'}),
          0);
      expect(aegisArgs().sublist(10), ['--changed-since', 'origin/main']);
      expect(run(codemagicScript, changed), 0);
      expect(aegisArgs(), isNot(contains('--changed-since')));
    });

    test('a shallow clone gets the commits it needs', () {
      final origin = repo.path;
      final (job, env) = gitlabJob({'changed-only': 'true'});
      for (final (name, text, variable, more) in [
        ('gitlab', script(job), 'CI_MERGE_REQUEST_DIFF_BASE_SHA', env),
        (
          'bitbucket',
          bitbucketScript({'AEGIS_CHANGED_ONLY': 'true'}),
          'BITBUCKET_PR_DESTINATION_COMMIT',
          bitbucketEnv
        ),
      ]) {
        repo = Directory(p.join(work.path, name));
        Process.runSync('git',
            ['clone', '-q', '--depth', '1', 'file://$origin', repo.path]);
        bool has() =>
            Process.runSync('git', ['cat-file', '-e', base],
                    workingDirectory: repo.path)
                .exitCode ==
            0;
        expect(has(), isFalse);
        expect(run(text, {...more, variable: base}), 0);
        expect(has(), isTrue, reason: name);
      }
    });
  });

  group('Bitbucket Code Insights', () {
    const url = 'http://api.bitbucket.org/2.0/repositories/team/app/commit/'
        'abc123/reports/aegis';
    List<String> calls() => [
          for (final line in lines('log'))
            if (line.startsWith('curl '))
              '${RegExp(r'--request (\w+)').firstMatch(line)![1]} '
                  '${line.split(' ').last}'
        ];

    test('the report, then the annotations, through the proxy', () {
      expect(
          run(bitbucketScript(), {...bitbucketEnv, 'FAKE_ANNOTATIONS': '[{}]'}),
          0);
      expect(calls(), ['DELETE $url', 'PUT $url', 'POST $url/annotations']);
      expect(lines('log').where((l) => l.startsWith('curl ')),
          everyElement(contains('--proxy http://localhost:29418 ')));
    });

    test('an audit that fails the step sends its report first', () {
      expect(
          run(bitbucketScript(),
              {...bitbucketEnv, 'FAKE_ANNOTATIONS': '[{}]', 'FAKE_CODE': '1'}),
          1);
      expect(calls(), ['DELETE $url', 'PUT $url', 'POST $url/annotations']);
    });

    test('no annotations, and no report at all', () {
      expect(
          run(bitbucketScript(), {...bitbucketEnv, 'FAKE_ANNOTATIONS': '[]'}),
          0);
      expect(calls(), ['DELETE $url', 'PUT $url']);
      // An audit that could not start writes no report.
      Directory(p.join(repo.path, 'aegis-report')).deleteSync(recursive: true);
      expect(run(bitbucketScript(), {...bitbucketEnv, 'FAKE_CODE': '2'}), 2);
      expect(calls(), isEmpty);
    });

    test('a report that is refused does not change the result', () {
      for (final refuse in ['DELETE', 'PUT', 'POST']) {
        expect(
            run(bitbucketScript(), {
              ...bitbucketEnv,
              'FAKE_ANNOTATIONS': '[{}]',
              'FAKE_REFUSE': refuse
            }),
            0,
            reason: refuse);
        if (refuse == 'PUT') expect(calls().last, 'PUT $url');
      }
    });

    test('the artifact is the folder of the reports', () {
      expect(bitbucketStep['artifacts']['upload'][0]['paths'],
          ['aegis-report/**']);
      expect(codemagic['artifacts'], ['aegis-report/**']);
    });
  });

  test('the versions in ci/ are not older than this one', () {
    List<int> parse(String v) => v.split('.').map(int.parse).toList();
    final current = parse(aegisVersion);
    final pin = RegExp(
        r'''(?:aegis/v|refs/tags/v|[vV]ersion: ['"]?|VERSION(?:[=:] ?['"]?|` \| `)|--version )(\d+\.\d+\.\d+)''');
    for (final f in Directory('ci').listSync(recursive: true)) {
      if (f is! File) continue;
      final pins = [
        for (final m in pin.allMatches(f
            .readAsStringSync()
            // Flutter's own version.
            .replaceAll(RegExp('FLUTTER_VERSION.*'), '')))
          m[1]!
      ];
      expect(pins, isNotEmpty, reason: f.path);
      for (final v in pins) {
        final found = parse(v);
        final older = [
          for (var i = 0; i < 3; i++) found[i].compareTo(current[i])
        ].firstWhere((c) => c != 0, orElse: () => 0);
        expect(older, isNot(-1), reason: '${f.path}: $v');
      }
    }
  });
}
