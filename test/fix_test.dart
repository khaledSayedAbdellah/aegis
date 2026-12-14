import 'dart:convert';
import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:aegis/src/fix/auto_fix.dart';
import 'package:aegis/src/fix/fixer.dart';
import 'package:aegis/src/fix/text_edit.dart';
import 'package:aegis/src/project.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import 'cli_test.dart' show aegis;

const _manifest = 'android/app/src/main/AndroidManifest.xml';
const _ns = 'xmlns:android="http://schemas.android.com/apk/res/android"';

/// `aegis fix`: the changes themselves, and what the command does with them.
void main() {
  /// [text] after the fix of [rule] for the findings on [lines].
  String fixed(String rule, String text,
      {String path = _manifest, Set<int> lines = const {1}}) {
    final r = autoFixes[rule]!.fix(ProjectFile(path, text), lines);
    expect(r.problems, isEmpty);
    return applyEdits(text, r.edits);
  }

  List<String> problems(String rule, String text, {String path = _manifest}) {
    final r = autoFixes[rule]!.fix(ProjectFile(path, text), {1});
    expect(r.edits, isEmpty);
    return [for (final x in r.problems) x.reason];
  }

  group('AEG-A02 turns backup off', () {
    test('true becomes false and nothing else moves', () {
      const before = '<?xml version="1.0"?>\r\n'
          '<!-- <application android:allowBackup="true"> -->\r\n'
          '<manifest $_ns>\r\n'
          '\t<application  android:label=" android:allowBackup=true"\r\n'
          "\t\tandroid:allowBackup = 'true' >\r\n"
          '\t\t<activity android:name=".A"/> <!-- keep   me -->\r\n'
          '\t</application>\r\n'
          '</manifest>';
      expect(fixed('AEG-A02', before),
          before.replaceFirst("allowBackup = 'true'", "allowBackup = 'false'"));
    });

    test('a missing attribute is added the way the others are written', () {
      String added(String tag) =>
          fixed('AEG-A02', '<manifest $_ns>$tag</manifest>')
              .split('<manifest $_ns>')
              .last
              .replaceFirst('</manifest>', '');
      expect(
          added('<application\n        android:label="a"\n'
              '        android:icon="b"></application>'),
          '<application\n        android:allowBackup="false"\n'
          '        android:label="a"\n'
          '        android:icon="b"></application>');
      expect(added('<application android:label="a"/>'),
          '<application android:allowBackup="false" android:label="a"/>');
      expect(added('<application></application>'),
          '<application android:allowBackup="false"></application>');
      expect(added('<application/>'),
          '<application android:allowBackup="false"/>');
      expect(added('<application />'),
          '<application android:allowBackup="false" />');
    });

    test('the namespace prefix of the file is used', () {
      expect(
          fixed(
              'AEG-A02',
              '<manifest xmlns:a="http://schemas.android.com/apk/res/android">'
                  '<application a:label="x"/></manifest>'),
          contains('<application a:allowBackup="false" a:label="x"/>'));
      expect(problems('AEG-A02', '<manifest><application/></manifest>').single,
          contains('xmlns:android'));
    });

    test('a value from somewhere else is left for a person', () {
      expect(
          problems(
                  'AEG-A02',
                  '<manifest $_ns><application '
                      'android:allowBackup="@bool/backup"/></manifest>')
              .single,
          contains('"@bool/backup"'));
    });
  });

  group('AEG-A03 removes the attribute', () {
    test('with its line, and only it', () {
      const before = '<manifest $_ns>\n'
          '  <application\n'
          '      android:label="a"\n'
          '      android:usesCleartextTraffic="true"\n'
          '      android:icon="b">\n'
          '  </application>\n'
          '</manifest>\n';
      expect(
          fixed('AEG-A03', before),
          before.replaceFirst(
              '      android:usesCleartextTraffic="true"\n', ''));
    });

    test('as the first, last or only attribute', () {
      String after(String tag) =>
          fixed('AEG-A03', '<manifest $_ns>$tag</manifest>');
      expect(
          after('<application android:usesCleartextTraffic="true" '
              'android:label="a"/>'),
          contains('><application android:label="a"/><'));
      expect(
          after('<application android:label="a"\n'
              '  android:usesCleartextTraffic="true">x</application>'),
          contains('><application android:label="a">x</application><'));
      expect(after('<application android:usesCleartextTraffic="true"/>'),
          contains('><application/><'));
    });

    test('tools:replace needs the attribute, so it becomes false', () {
      final out = fixed(
          'AEG-A03',
          '<manifest $_ns xmlns:tools="http://schemas.android.com/tools">'
              '<application android:usesCleartextTraffic="true" '
              'tools:replace="android:label, android:usesCleartextTraffic"/>'
              '</manifest>');
      expect(out, contains('android:usesCleartextTraffic="false"'));
    });
  });

  test('both manifest fixes can change one tag', () {
    const text = '<manifest $_ns><application '
        'android:usesCleartextTraffic="true" android:label="a"/></manifest>';
    final file = ProjectFile(_manifest, text);
    final edits = [
      for (final id in ['AEG-A03', 'AEG-A02'])
        ...autoFixes[id]!.fix(file, {1}).edits
    ];
    expect(
        applyEdits(text, edits),
        '<manifest $_ns><application android:allowBackup="false" '
        'android:label="a"/></manifest>');
  });

  group('AEG-A07 turns R8 on in the release build type only', () {
    test('Groovy', () {
      const before = '''
android {
  buildTypes {
    debug { minifyEnabled false }
    release {
      // minifyEnabled false
      minifyEnabled   false // too slow
      signingConfig signingConfigs.release
    }
    staging { minifyEnabled false }
  }
}
''';
      expect(
          fixed('AEG-A07', before, path: 'android/app/build.gradle'),
          before.replaceFirst(
              'minifyEnabled   false // too', 'minifyEnabled   true // too'));
      expect(
          fixed('AEG-A07', before.replaceFirst('   false', ' = false'),
              path: 'android/app/build.gradle'),
          contains('minifyEnabled = true // too slow'));
    });

    test('Kotlin', () {
      const before = '''
android {
    buildTypes {
        getByName("debug") { isMinifyEnabled = false }
        getByName("release") {
            isMinifyEnabled = false
            isShrinkResources = false
        }
    }
}
''';
      expect(
          fixed('AEG-A07', before, path: 'android/app/build.gradle.kts'),
          before.replaceFirst('            isMinifyEnabled = false',
              '            isMinifyEnabled = true'));
    });
  });

  group('AEG-P10 adds the options', () {
    const added = ' --obfuscate --split-debug-info=build/symbols';
    String after(String text, {Set<int> lines = const {1}}) =>
        fixed('AEG-P10', text, path: 'build.sh', lines: lines);

    test('right after the command, whatever follows it', () {
      expect(after('flutter build apk'), 'flutter build apk$added');
      expect(after('flutter build apk --release > log.txt 2>&1 # x'),
          'flutter build apk$added --release > log.txt 2>&1 # x');
      expect(after("sh 'flutter build ipa'"), "sh 'flutter build ipa$added'");
      expect(after('OUT=\$(flutter build ios --no-codesign)'),
          'OUT=\$(flutter build ios$added --no-codesign)');
      expect(after('flutter build appbundle \\\r\n  --flavor prod\r\n'),
          'flutter build appbundle$added \\\r\n  --flavor prod\r\n');
    });

    test('a symbols folder that is there stays', () {
      expect(after('flutter build apk --split-debug-info=sym'),
          'flutter build apk --obfuscate --split-debug-info=sym');
    });

    test('only on the lines of the findings', () {
      expect(
          after(
              'flutter build apk\n'
              'flutter build ipa --obfuscate --split-debug-info=x\n'
              'flutter build apk --debug\n'
              'flutter build apk && flutter build ios\n',
              lines: {2, 3, 4}),
          'flutter build apk\n'
          'flutter build ipa --obfuscate --split-debug-info=x\n'
          'flutter build apk --debug\n'
          'flutter build apk$added && flutter build ios$added\n');
    });

    test('--analyze-size cannot be combined with it', () {
      expect(
          problems('AEG-P10', 'flutter build apk --analyze-size',
                  path: 'build.sh')
              .single,
          contains('--analyze-size'));
    });
  });

  group('the change shown', () {
    List<String> shown(String text, List<TextEdit> edits) => [
          for (final h in diffOf(text, edits)) ...[
            '@${h.line}',
            for (final l in h.removed) '-$l',
            for (final l in h.added) '+$l',
          ]
        ];
    test('has only the lines that differ', () {
      const text = 'a\nb x\nc\nd\n';
      expect(shown(text, [const TextEdit(4, 5, 'y')]), ['@2', '-b x', '+b y']);
      expect(shown(text, [const TextEdit.insert(1, '\nnew')]), ['@2', '+new']);
      expect(shown(text, [const TextEdit(1, 5, '')]), ['@2', '-b x']);
      expect(
          shown(text, [const TextEdit(8, 9, 'D'), const TextEdit(0, 1, 'A')]),
          ['@1', '-a', '+A', '@4', '-d', '+D']);
      expect(
          shown(text, [const TextEdit(2, 3, 'B'), const TextEdit(4, 5, 'y')]),
          ['@2', '-b x', '+B y']);
    });
    test('two changes of the same text are refused', () {
      expect(
          () => applyEdits(
              'abc', [const TextEdit(0, 2, 'x'), const TextEdit(1, 3, 'y')]),
          throwsStateError);
    });
  });

  // A project with all four findings, in git unless [git] is false.
  Directory project({bool git = true, String yaml = 'profile: l2+r\n'}) {
    final dir = Directory.systemTemp.createTempSync('aegis_fix_');
    addTearDown(() => dir.deleteSync(recursive: true));
    void put(String path, List<int> bytes) => File(p.join(dir.path, path))
      ..parent.createSync(recursive: true)
      ..writeAsBytesSync(bytes);
    put('pubspec.yaml',
        'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n'.codeUnits);
    put('lib/main.dart', 'void main() {}\n'.codeUnits);
    put('aegis.yaml', yaml.codeUnits);
    // With a byte order mark and text outside ASCII.
    put(_manifest, [
      0xEF, 0xBB, 0xBF, //
      ...utf8.encode('<manifest $_ns>\r\n'
          '  <application\r\n'
          '      android:label="متجري"\r\n'
          '      android:usesCleartextTraffic="true"\r\n'
          '      android:allowBackup="true"/>\r\n'
          '</manifest>\r\n')
    ]);
    put(
        'android/app/build.gradle',
        'android { buildTypes { release {\n  minifyEnabled false\n} } }\n'
            .codeUnits);
    put('build.sh', 'flutter build apk --release\n'.codeUnits);
    if (git) _git(dir, ['init', '-q']);
    if (git) _commit(dir);
    return dir;
  }

  Map<String, List<int>> files(Directory dir) => {
        for (final f in [_manifest, 'android/app/build.gradle', 'build.sh'])
          f: File(p.join(dir.path, f)).readAsBytesSync()
      };
  Future<ProcessResult> fix(Directory dir, List<String> args) =>
      aegis(['fix', ...args, '--project', dir.path]);

  group('aegis fix', () {
    test('RULE changes that rule only, --all the rest', () async {
      final dir = project();
      final before = files(dir);
      final one = await fix(dir, ['aeg-a02', '--apply']);
      expect(one.exitCode, 0, reason: '${one.stdout}${one.stderr}');
      expect(one.stdout, contains('Fixed AEG-A02. No new findings.'));
      expect(one.stdout, contains('May affect: '));
      expect(one.stdout, isNot(contains('AEG-A03')));
      final after = files(dir);
      expect(
          utf8.decode(after[_manifest]!),
          utf8
              .decode(before[_manifest]!)
              .replaceFirst('allowBackup="true"', 'allowBackup="false"'));
      expect(after[_manifest]!.take(3), [0xEF, 0xBB, 0xBF]);
      expect(after['build.sh'], before['build.sh']);
      expect(after['android/app/build.gradle'],
          before['android/app/build.gradle']);

      _commit(dir);
      final all = await fix(dir, ['--all', '--apply']);
      expect(all.exitCode, 0, reason: '${all.stdout}${all.stderr}');
      expect(all.stdout, contains('Fixed AEG-A03, AEG-A07, AEG-P10.'));
      final report = await runAudit(dir.path, offline: true);
      for (final r
          in report.results.where((r) => autoFixes[r.meta.id] != null)) {
        expect(r.status, RuleStatus.passed, reason: r.meta.id);
      }
      _commit(dir);
      final again = await fix(dir, ['--all', '--apply']);
      expect(again.exitCode, 0);
      expect(again.stdout, contains('Nothing to fix automatically.'));
    });

    test('without a terminal it only shows the change', () async {
      final dir = project();
      final before = files(dir);
      final r = await fix(dir, ['--all']);
      expect(r.exitCode, 0);
      expect(
          r.stdout,
          stringContainsInOrder([
            _manifest,
            '  -       android:usesCleartextTraffic="true"\n',
            '  -       android:allowBackup="true"/>\n',
            '  +       android:allowBackup="false"/>\n',
          ]));
      expect(r.stdout, contains('Add --apply to write it.'));
      expect(files(dir), before);
    });

    test('--apply leaves files alone that git could not bring back', () async {
      final dir = project();
      File(p.join(dir.path, 'build.sh'))
          .writeAsStringSync('flutter build apk --release\n# mine\n');
      final before = files(dir);
      final all = await fix(dir, ['--all', '--apply']);
      expect(all.exitCode, 1);
      expect(all.stderr, contains('build.sh already has uncommitted changes'));
      expect(all.stderr, isNot(contains(_manifest)));
      expect(files(dir), before);
      // Another file is no reason to stop.
      expect((await fix(dir, ['AEG-A07', '--apply'])).exitCode, 0);
      final forced = await fix(dir, ['AEG-P10', '--apply', '--allow-dirty']);
      expect(forced.exitCode, 0, reason: '${forced.stderr}');
      expect(utf8.decode(files(dir)['build.sh']!), endsWith('# mine\n'));

      final plain = project(git: false);
      final r = await fix(plain, ['AEG-A07', '--apply']);
      expect(r.exitCode, 1);
      expect(r.stderr, contains('build.gradle is not in git'));
    });

    test('a rule asked for by name is looked at in every profile', () async {
      final dir = project(yaml: 'profile: l1\n');
      final all = await fix(dir, ['--all']);
      expect(all.stdout, isNot(contains('AEG-P10')));
      final named = await fix(dir, ['AEG-P10', '--apply']);
      expect(named.exitCode, 0, reason: '${named.stderr}');
      expect(named.stdout, contains('Fixed AEG-P10.'));
      expect(
          (await fix(project(yaml: 'profile: l1\n'), ['--all', '-p', 'l1+r']))
              .stdout,
          contains('AEG-P10'));
    });

    test('accepted findings stay', () async {
      final dir = project(
          yaml: 'profile: l2+r\nignore: [{rule: AEG-A02, reason: ok}]\n'
              'rules: {AEG-A07: false}\n');
      final r = await fix(dir, ['AEG-A02', 'AEG-A07', '--apply']);
      expect(r.exitCode, 0);
      expect(r.stdout, contains('AEG-A02: turned off or accepted'));
      expect(r.stdout, contains('AEG-A07: turned off or accepted'));
      final all = await fix(dir, ['--all', '--apply']);
      expect(all.stdout, contains('Fixed AEG-A03, AEG-P10.'));
    });

    test('says what it cannot fix', () async {
      final dir = project();
      final none = await fix(dir, ['AEG-D02', '--apply']);
      expect(none.exitCode, 1);
      expect(none.stdout, contains('AEG-D02 has no automatic fix.'));
      expect(none.stdout, contains('What to do: '));
      expect(none.stdout, isNot(contains('auditing')));

      File(p.join(dir.path, 'build.sh'))
          .writeAsStringSync('flutter build apk --analyze-size\n');
      final left = await fix(dir, ['AEG-P10', '--apply']);
      expect(left.exitCode, 1);
      expect(left.stdout, contains('AEG-P10 is left for you. build.sh:1: '));
    });

    test('wrong usage changes nothing', () async {
      final dir = project();
      final before = files(dir);
      Future<String> wrong(List<String> args) async {
        final r = await fix(dir, [...args, '--apply']);
        expect(r.exitCode, 2, reason: '$args');
        return '${r.stderr}';
      }

      final nothing = await wrong([]);
      for (final id in autoFixes.keys) {
        expect(nothing, contains(id));
      }
      expect(await wrong(['--all', 'AEG-A02']), contains('not both'));
      expect(await wrong(['AEG-X99']), contains('no rule "AEG-X99"'));
      expect(await wrong(['lib']), contains('--project'));
      expect(await wrong(['--all', '-p', 'nope']), contains('Unknown profile'));
      expect(files(dir), before);
      final empty = Directory.systemTemp.createTempSync('aegis_fix_');
      addTearDown(() => empty.deleteSync(recursive: true));
      expect((await fix(empty, ['--all'])).exitCode, 2);
    });

    test('a native project, below the root of its repository', () async {
      final dir = Directory.systemTemp.createTempSync('aegis_fix_');
      addTearDown(() => dir.deleteSync(recursive: true));
      void put(String path, String text) => File(p.join(dir.path, path))
        ..parent.createSync(recursive: true)
        ..writeAsStringSync(text);
      put('app/mobile/src/main/AndroidManifest.xml',
          '<manifest $_ns><application android:allowBackup="true"/></manifest>');
      put('app/mobile/src/main/java/A.kt', 'class A\n');
      put('app/mobile/build.gradle.kts',
          'plugins { id("com.android.application") }\n');
      put('app/settings.gradle.kts', 'include(":mobile")\n');
      _git(dir, ['init', '-q']);
      _commit(dir);
      final r =
          await fix(Directory(p.join(dir.path, 'app')), ['AEG-A02', '--apply']);
      expect(r.exitCode, 0, reason: '${r.stdout}${r.stderr}');
      expect(r.stdout, contains('mobile/src/main/AndroidManifest.xml'));
      expect(
          File(p.join(dir.path, 'app/mobile/src/main/AndroidManifest.xml'))
              .readAsStringSync(),
          contains('android:allowBackup="false"'));
    });
  }, timeout: const Timeout(Duration(minutes: 3)));

  group('the result is checked', () {
    Future<(Directory, FixPlan)> plan() async {
      final dir = project(git: false);
      final report = await auditForFix(dir.path, AegisConfig.load(dir.path));
      return (dir, FixPlan.of(report, autoFixes.keys.toSet()));
    }

    test('files are put back when a finding is still there', () async {
      final (dir, p) = await plan();
      final before = files(dir);
      expect(p.findings.map((f) => f.ruleId).toSet(), autoFixes.keys.toSet());
      Map<String, List<int>>? during;
      final problem = await p.apply(() async {
        during = files(dir);
        return p.report;
      });
      expect(problem, contains('did not fix'));
      expect(during, isNot(before));
      expect(files(dir), before);
    });

    test('files are put back when the audit fails', () async {
      final (dir, p) = await plan();
      final before = files(dir);
      expect(await p.apply(() => throw const FormatException('broken')),
          contains('broken'));
      expect(files(dir), before);
    });

    test('a file that changed since it was read is not written', () async {
      final (dir, plan_) = await plan();
      File(p.join(dir.path, 'build.sh')).writeAsStringSync('# new\n');
      final before = files(dir);
      expect(await plan_.apply(() async => fail('must not audit')),
          contains('build.sh changed in the meantime'));
      expect(files(dir), before);
    });

    test('a new finding, or a check that stops working, is worse', () async {
      final dir = project(git: false);
      final config = AegisConfig.load(dir.path);
      final before = await auditForFix(dir.path, config);
      expect(worse(before, await auditForFix(dir.path, config)), isNull);
      final dart = File(p.join(dir.path, 'lib', 'main.dart'));
      dart.writeAsStringSync("final u = 'http://api.shop.com';\n");
      expect(worse(before, await auditForFix(dir.path, config)),
          contains('new finding, AEG-D02 in lib/main.dart'));
      dart.writeAsStringSync('void main() {}\n');
      File(p.join(dir.path, 'database.rules.json')).writeAsStringSync('no');
      expect(worse(before, await auditForFix(dir.path, config)),
          allOf(contains('AEG-P12'), contains('cannot be checked')));
    });
  });

  group('the HTML report', () {
    Future<AuditReport> report({String yaml = 'profile: l2+r\n'}) =>
        runAudit(project(git: false, yaml: yaml).path, offline: true);

    test('has the command and a copy button at each rule with a fix', () async {
      final r = await report();
      for (final (lang, copy) in [('en', 'Copy'), ('ar', 'نسخ')]) {
        final html = renderHtml(r, lang: lang);
        final cards = {
          for (final c in html
              .split('<details class="card')
              .where((c) => c.contains('</code></summary>')))
            RegExp(r'<code>(AEG-\w+)</code></summary>').firstMatch(c)![1]!:
                c.split('</details>').first
        };
        for (final x in r.failed) {
          final id = x.meta.id;
          expect(
              cards[id]!.contains('<code>aegis fix $id</code>') &&
                  cards[id]!.contains('>$copy</button>'),
              autoFixes.containsKey(id),
              reason: id);
        }
        expect(html, contains('<code>aegis fix --all</code>'));
        expect('<button'.allMatches(html).length, 5);
        // Shown by the script only: without it the button does nothing.
        expect('<button type="button" hidden '.allMatches(html).length, 5);
      }
    });

    test('has none without something to fix, and never in the PDF', () async {
      expect(renderHtml(await report(), compact: true),
          isNot(contains('aegis fix')));
      final off = await report(
          yaml: 'rules: {AEG-A02: false, AEG-A03: false, AEG-A07: false}\n');
      for (final text in ['aegis fix', '<script', '<button']) {
        expect(renderHtml(off), isNot(contains(text)));
      }
      // One rule: its own command is enough.
      final one =
          await report(yaml: 'rules: {AEG-A02: false, AEG-A03: false}\n');
      expect(renderHtml(one), contains('aegis fix AEG-A07'));
      expect(renderHtml(one), isNot(contains('--all')));
    });
  });
}

void _git(Directory dir, List<String> args) {
  final r = Process.runSync('git', ['-C', dir.path, ...args]);
  if (r.exitCode != 0) fail('git $args: ${r.stderr}');
}

void _commit(Directory dir) {
  _git(dir, ['add', '-A']);
  _git(dir, [
    '-c', 'user.name=t', '-c', 'user.email=t@example.com', //
    '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', //
    'commit', '-q', '--allow-empty', '-m', 'x',
  ]);
}
