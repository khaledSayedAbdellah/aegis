import 'dart:io';
import 'dart:convert';

import 'package:aegis/aegis.dart';
import 'package:aegis/src/cli/arguments.dart';
import 'package:aegis/src/security/runtime_security.dart';
import 'package:archive/archive.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';
import 'package:yaml/yaml.dart';
import 'package:aegis/src/binary/locate.dart'
    show
        findBuiltBinary,
        findNewestBinary,
        flutterApkDir,
        flutterBundleDir,
        projectOf;
import 'package:aegis/src/util.dart' show parseMenuChoice;

final aegisBin = p.absolute('bin/aegis.dart');

/// Runs the CLI in a fresh process, from the aegis package directory so that
/// its dependencies resolve.
Future<ProcessResult> aegis(List<String> args) =>
    Process.run(Platform.resolvedExecutable, [aegisBin, ...args],
        environment: {'LANG': 'en_US.UTF-8', 'LC_ALL': 'en_US.UTF-8'});

Directory project() {
  final dir = Directory.systemTemp.createTempSync('aegis_cli_');
  addTearDown(() => dir.deleteSync(recursive: true));
  File(p.join(dir.path, 'pubspec.yaml')).writeAsStringSync(
      'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n');
  Directory(p.join(dir.path, 'lib')).createSync();
  File(p.join(dir.path, 'lib', 'main.dart'))
      .writeAsStringSync('void main() {}\n');
  return dir;
}

File put(Directory root, String rel, {List<int>? bytes, DateTime? modified}) {
  final f = File(p.join(root.path, rel))..parent.createSync(recursive: true);
  f.writeAsBytesSync(bytes ?? [0]);
  if (modified != null) f.setLastModifiedSync(modified);
  return f;
}

void main() {
  test('every listed rule has its own id', () async {
    final r = await aegis(['--list-rules']);
    expect(r.exitCode, 0);
    final ids = [
      for (final line in (r.stdout as String).split('\n'))
        if (line.startsWith('AEG-')) line.split(' ').first
    ];
    expect(ids, isNotEmpty);
    expect(ids.toSet().length, ids.length,
        reason: 'baseline entries and aegis.yaml overrides are keyed by id');
    expect(r.stdout, contains('AEG-P10  medium   R'));
    expect(r.stdout, contains('AEG-P11  medium   L1'));
  });

  test('a corrupt APK manifest fails before scoring', () async {
    final dir = project();
    final manifest = 'broken'.codeUnits;
    final zip = ZipEncoder().encode(Archive()
      ..addFile(ArchiveFile('AndroidManifest.xml', manifest.length, manifest)));
    final apk = put(dir, 'invalid.apk', bytes: zip);
    final r = await aegis(
        [dir.path, '--apk', apk.path, '--offline', '--min-score', '90']);
    expect(r.exitCode, 2);
    expect(r.stderr, contains('AndroidManifest.xml'));
    expect(r.stdout, isNot(contains('100/100')));
  });

  test('strict mode fails when a rule reaches no verdict', () async {
    final dir = project();
    put(dir, 'database.rules.json', bytes: 'not json'.codeUnits);
    final report = p.join(dir.path, 'report');
    final r = await aegis(
        [dir.path, '--offline', '--strict', '-f', 'json', '-o', report]);
    expect(r.exitCode, 2);
    expect(r.stderr, contains('AEG-P12'));
    final json = jsonDecode(File('$report.json').readAsStringSync()) as Map;
    final rule = (json['rules'] as List)
        .cast<Map>()
        .singleWhere((r) => r['id'] == 'AEG-P12');
    expect(rule['status'], 'incomplete');
  });

  group('a static audit of an app with Android and iOS folders', () {
    const example = 'example/vulnerable_app';

    test('the CI smoke command fails on findings, not on completeness',
        () async {
      final out = Directory.systemTemp.createTempSync('aegis_ci_');
      addTearDown(() => out.deleteSync(recursive: true));
      final report = p.join(out.path, 'aegis-example');
      // Keep in step with the smoke job in .github/workflows/ci.yml.
      final r = await aegis([
        example,
        '--strict',
        '--offline',
        '-f',
        'console,json,sarif,html',
        '-o',
        report
      ]);
      expect(r.exitCode, 1, reason: '${r.stdout}${r.stderr}');
      expect(r.stderr, isNot(contains('audit incomplete')));
      final json = jsonDecode(File('$report.json').readAsStringSync()) as Map;
      expect(json['complete'], isTrue);
      for (final format in ['sarif', 'html']) {
        expect(File('$report.$format').existsSync(), isTrue, reason: format);
      }
    });

    test('--update-baseline accepts the findings of a complete audit',
        () async {
      final out = Directory.systemTemp.createTempSync('aegis_baseline_');
      addTearDown(() => out.deleteSync(recursive: true));
      final baseline = p.join(out.path, 'aegis-baseline.json');
      final written = await aegis(
          [example, '--offline', '--baseline', baseline, '--update-baseline']);
      expect(written.exitCode, 0, reason: '${written.stdout}${written.stderr}');
      expect(written.stderr, isNot(contains('baseline was not updated')));
      final entries = jsonDecode(File(baseline).readAsStringSync()) as Map;
      expect(entries, isNotEmpty);

      // Every finding is now known, so only the score gate can still fail.
      final report = p.join(out.path, 'report');
      final again = await aegis([
        example,
        '--offline',
        '--strict',
        '--baseline',
        baseline,
        '--fail-on',
        'low',
        '--min-score',
        '0',
        '-f',
        'json',
        '-o',
        report
      ]);
      expect(again.exitCode, 0, reason: '${again.stdout}${again.stderr}');
    });

    test('--update-baseline still refuses an incomplete audit', () async {
      final dir = project();
      // Rules that cannot be parsed leave AEG-P12 without a verdict.
      put(dir, 'database.rules.json', bytes: 'not json'.codeUnits);
      final r = await aegis([dir.path, '--offline', '--update-baseline']);
      expect(r.exitCode, 2, reason: '${r.stdout}${r.stderr}');
      expect(r.stderr, contains('baseline was not updated'));
      expect(
          File(p.join(dir.path, 'aegis-baseline.json')).existsSync(), isFalse);
    });
  });

  group('runtime_security scenario consent', () {
    test('the flag is off by default and only offered by run', () {
      expect(auditParser(run: true).parse([])['runtime-scenario'], isFalse);
      expect(auditParser(run: true).usage, contains('--runtime-scenario'));
      expect(auditParser().usage, isNot(contains('--runtime-scenario')));
    });

    test('enabled: true in aegis.yaml never runs the project command',
        () async {
      final dir = project();
      final marker = File(p.join(dir.path, 'scenario-ran'));
      final config = AegisConfig(runtimeSecurity: {
        'enabled': true,
        'platform': 'android',
        'device': 'emulator-5554',
        'command': ['touch', marker.path],
        'python': 'touch',
      });
      final result = await runRuntimeSecurity(
          p.join(dir.path, 'missing.apk'), dir.path, config,
          platform: 'android', enabled: false);
      expect(result.requested, isFalse);
      expect(marker.existsSync(), isFalse);
      expect(Directory(dir.path).listSync().map((e) => p.basename(e.path)),
          unorderedEquals(['pubspec.yaml', 'lib']));
    });

    test('run reports a configured scenario it did not execute', () async {
      final dir = project();
      put(dir, 'app.apk',
          bytes: File('test/fixtures/apk/secure.apk').readAsBytesSync());
      final marker = File(p.join(dir.path, 'scenario-ran'));
      File(p.join(dir.path, 'aegis.yaml'))
          .writeAsStringSync('profile: l2+r\nlang: en\napk: app.apk\n'
              'runtime_security:\n  enabled: true\n  platform: android\n'
              '  device: emulator-5554\n  command: [touch, ${marker.path}]\n'
              '  python: touch\n');
      final report = p.join(dir.path, 'report');
      final r = await aegis([
        'run',
        dir.path,
        '--mode',
        'apk',
        '--offline',
        '--no-probe',
        '--no-open',
        '-f',
        'json',
        '-o',
        report
      ]);
      expect(r.exitCode, isNot(2), reason: '${r.stdout}${r.stderr}');
      expect(r.stdout, contains('Pass --runtime-scenario'));
      expect(marker.existsSync(), isFalse);
      final rules = ((jsonDecode(File('$report.json').readAsStringSync())
              as Map)['rules'] as List)
          .cast<Map>();
      for (final id in ['AEG-R09', 'AEG-R10']) {
        expect(
            rules.singleWhere((r) => r['id'] == id)['status'], 'notApplicable');
      }
    });
  });

  test('options removed in 2.0.0 are usage errors', () async {
    // No platform is selected, so setup could not install anything even if
    // it accepted these.
    for (final args in [
      ['setup', '--aab'],
      ['setup', '--lang', 'en'],
      ['doctor', '--lang', 'en'],
      ['probe', '-l', 'en'],
    ]) {
      final r = await aegis(args);
      expect(r.exitCode, 2, reason: args.join(' '));
      expect(r.stderr, contains('Run "aegis --help" for usage.'));
      expect(r.stdout, isEmpty);
    }
  });

  test('an option before the command is refused, not ignored', () async {
    final dir = project();
    final r = await aegis([
      '--fail-on', 'high', 'run', dir.path, '--mode', 'code', '--no-open' //
    ]);
    expect(r.exitCode, 2);
    expect(r.stderr, contains('aegis run --fail-on'));
    expect(r.stdout, isEmpty);
    final unknown = await aegis(['doctor', '--fail-on', 'high', '--help']);
    expect(unknown.exitCode, 2);
    expect(unknown.stderr, contains('"aegis doctor" has no option'));
  });

  test('aegis.yaml mistakes stop the audit; old entries are only reported',
      () async {
    final dir = project();
    final yaml = File(p.join(dir.path, 'aegis.yaml'))
      ..writeAsStringSync('fial_on: high\n');
    final typo = await aegis([dir.path, '--offline']);
    expect(typo.exitCode, 2);
    expect(typo.stderr, contains('Did you mean "fail_on"?'));

    yaml.writeAsStringSync('rasp: {packages: []}\nrules: {AEG-P01: false}\n');
    final old = await aegis([dir.path, '--offline', '--no-pub-get']);
    expect(old.exitCode, 0, reason: '${old.stdout}${old.stderr}');
    expect(old.stderr, contains('"rasp" is not read since aegis 2.0.0'));
    expect(old.stderr, contains('there is no rule "AEG-P01"'));
  });

  test('CI and tool scripts do not use options removed in 2.0.0', () {
    final call = RegExp(
        r'aegis(?:\.dart)?"?\s+(setup|doctor|probe)\b[^\n]*\s(?:--lang|-l|--aab)\b');
    final files = [
      for (final dir in ['tool', 'action', 'ci', '.github'])
        ...Directory(dir).listSync(recursive: true).whereType<File>().where(
            (f) => const {'.sh', '.yml', '.md'}.contains(p.extension(f.path))),
      File('README.md'),
    ];
    expect(files.length, greaterThan(8));
    for (final f in files) {
      // A command can continue on the next line.
      final text = f.readAsStringSync().replaceAll(RegExp(r'\\\r?\n\s*'), ' ');
      expect(call.firstMatch(text)?[0], isNull, reason: f.path);
    }
  });

  test('conflicting setup platforms name only options that exist', () async {
    final r = await aegis(['setup', '--android', '--ios']);
    expect(r.exitCode, 2);
    expect(r.stderr, contains('--both'));
    expect(r.stderr, isNot(contains('--aab')));
  });

  test('AAB runtime probe requires a matching signed APK', () async {
    final bundle = p.absolute('test/fixtures/aab/vulnerable.aab');
    final missing = await aegis(['probe', bundle]);
    expect(missing.exitCode, 2);
    expect(missing.stderr, contains('--probe-apk'));
    final mismatch = await aegis([
      'probe',
      bundle,
      '--probe-apk',
      p.absolute('test/fixtures/apk/secure.apk')
    ]);
    expect(mismatch.exitCode, 2);
    expect(mismatch.stderr, contains('same package name and version code'));
  });

  test('strict mode catches skipped AAB probes outside MAS-R', () async {
    final dir = project();
    put(dir, 'app.aab',
        bytes: File('test/fixtures/aab/secure.aab').readAsBytesSync());
    File(p.join(dir.path, 'aegis.yaml'))
        .writeAsStringSync('profile: l1\nlang: en\naab: app.aab\n'
            'probe_apk: dist/signed.apk\nprobe_cert_sha256: invalid\n');
    final report = p.join(dir.path, 'report');
    final args = [
      'run',
      dir.path,
      '--mode',
      'aab',
      '--offline',
      '--strict',
      '--no-open',
      '-f',
      'json',
      '-o',
      report
    ];
    Map readReport() =>
        jsonDecode(File('$report.json').readAsStringSync()) as Map;
    final result = await aegis(args);
    expect(result.exitCode, 2, reason: '${result.stdout}${result.stderr}');
    expect(result.stdout, contains('probe_cert_sha256 must be a SHA-256'));
    expect(result.stderr, contains('audit incomplete (--strict)'));
    expect(readReport()['complete'], isFalse);

    final optedOut = await aegis([...args, '--no-probe']);
    // Opting out requests no runtime observation: static platform evidence is
    // reported, but it is not an unfinished check.
    expect(optedOut.exitCode, 0,
        reason: '${optedOut.stdout}${optedOut.stderr}');
    expect(readReport()['complete'], isTrue);
    final rules = (readReport()['rules'] as List).cast<Map>();
    expect(rules.singleWhere((r) => r['id'] == 'AEG-N05')['status'],
        'evidenceOnly');
    expect(rules.singleWhere((r) => r['id'] == 'AEG-R09')['status'],
        'notApplicable');
  });

  test('AAB probe resolves the YAML companion path and accepts CLI overrides',
      () async {
    final dir = project();
    put(dir, 'app.aab',
        bytes: File('test/fixtures/aab/vulnerable.aab').readAsBytesSync());
    final wrong = put(dir, 'dist/other.apk',
        bytes: File('test/fixtures/apk/secure.apk').readAsBytesSync());
    final config = File(p.join(dir.path, 'aegis.yaml'));
    final hex = List.filled(64, 'a').join();
    config.writeAsStringSync(
        'aab: app.aab\nprobe_apk: dist/other.apk\nprobe_cert_sha256: "$hex"\n');
    final args = ['probe', '--project', dir.path];
    final configured = await aegis(args);
    expect(configured.exitCode, 2);
    expect(configured.stderr, contains('same package name and version code'));

    final pinOverride =
        await aegis([...args, '--probe-cert-sha256', 'invalid']);
    expect(pinOverride.stderr, contains('must be a SHA-256'));

    config.writeAsStringSync(
        'aab: app.aab\nprobe_apk: absent.apk\nprobe_cert_sha256: "$hex"\n');
    final pathOverride = await aegis([...args, '--probe-apk', wrong.path]);
    expect(pathOverride.stderr, contains('same package name and version code'));
  });

  group('Finding the built APK/AAB', () {
    test('newest release file wins, debug builds are ignored', () {
      final dir = project();
      final t0 = DateTime(2026, 1, 1);
      put(dir, '$flutterApkDir/app-staging-release.apk', modified: t0);
      put(dir, '$flutterApkDir/app-prod-release.apk',
          modified: t0.add(const Duration(hours: 1)));
      put(dir, '$flutterApkDir/app-debug.apk',
          modified: t0.add(const Duration(hours: 5)));
      put(dir, '$flutterBundleDir/prodRelease/app-prod-release.aab',
          modified: t0.add(const Duration(hours: 2)));
      put(dir, '$flutterBundleDir/devDebug/app-dev-debug.aab',
          modified: t0.add(const Duration(hours: 9)));

      expect(p.basename(findBuiltBinary(dir.path, 'apk')!.path),
          'app-prod-release.apk');
      expect(p.basename(findBuiltBinary(dir.path, 'aab')!.path),
          'app-prod-release.aab');
      expect(
          p.basename(findNewestBinary(dir.path)!.path), 'app-prod-release.aab');
    });

    test('nothing built', () {
      final dir = project();
      expect(findBuiltBinary(dir.path, 'apk'), isNull);
      expect(findNewestBinary(dir.path), isNull);
    });

    test('projectOf finds the project a build file came from', () {
      final dir = project();
      final apk = put(dir, '$flutterApkDir/app-prod-release.apk');
      expect(p.canonicalize(projectOf(apk.path)!), p.canonicalize(dir.path));
      // A file outside any Flutter project has none.
      final loose = Directory.systemTemp.createTempSync('aegis_loose_');
      addTearDown(() => loose.deleteSync(recursive: true));
      expect(projectOf(put(loose, 'app.apk').path), isNull);
    });
  });

  test('menu answers in Arabic and Persian digits', () {
    expect(parseMenuChoice('3', 4), 3);
    expect(parseMenuChoice(' 2 \r', 4), 2);
    expect(parseMenuChoice('٣', 4), 3);
    expect(parseMenuChoice('۴', 4), 4);
    expect(parseMenuChoice('5', 4), isNull);
    expect(parseMenuChoice('', 4), isNull);
    expect(parseMenuChoice('\uFFFD', 4), isNull);
    expect(parseMenuChoice(null, 4), isNull);
  });

  group('aegis init', () {
    test('writes aegis.yaml and refuses to overwrite it', () async {
      final dir = project();
      final r =
          await aegis(['init', dir.path, '--profile', 'l2', '--lang', 'ar']);
      expect(r.exitCode, 0, reason: '${r.stdout}${r.stderr}');
      expect(r.stdout, contains('aegis setup'),
          reason: 'the next step after init');
      final config = AegisConfig.load(dir.path);
      expect(config.profile.toString(), 'L2');
      expect(config.lang, 'ar');
      expect(config.failOn, Severity.high);
      final yaml = File(p.join(dir.path, 'aegis.yaml')).readAsStringSync();
      final settings = loadYaml(yaml) as Map;
      expect(
          settings.keys,
          unorderedEquals([
            'profile',
            'lang',
            'fail_on',
            'min_score',
            'scan_packages',
            'private_packages',
            'package_mirrors',
            'exclude',
            'rules',
            'ignore',
            'baseline',
            'mode',
            'apk',
            'aab',
            'ipa',
            'probe_apk',
            'probe_cert_sha256',
            'keep_emulators',
            'client_report',
            'ios_target',
            'ios_control_device',
            'ios_jailbreak_device',
            'ios_resigned_ipa',
            'ios_simulator',
            'ios_simulator_app',
            'ios_simulator_flavor',
            'ios_simulator_target',
            'ios_xcode_project',
            'ios_xcode_scheme',
            'ios_xcode_configuration',
            'tracker_signatures',
            'custom_rules',
            'runtime_security',
            'network_test',
          ]));
      expect(config.customRules, isEmpty);
      for (final key in [
        'apk',
        'aab',
        'ipa',
        'probe_apk',
        'ios_resigned_ipa',
        'ios_simulator_app',
        'ios_simulator_target',
        'ios_xcode_project'
      ]) {
        expect(settings[key], '<path-to-file>', reason: key);
      }
      expect(config.runtimeSecurity['enabled'], isFalse);
      expect(config.runtimeSecurity['command'], isEmpty);
      expect(config.trackerSignatures, isNull);
      expect(config.scanPackages, isTrue);
      expect(config.keepEmulators, isFalse);
      expect(config.clientReport, isFalse);
      expect(config.minScore, isNull);
      expect(config.exclude, isEmpty);
      expect(config.disabledRules, isEmpty);
      expect(config.severityOverrides, isEmpty);
      expect(config.baseline, 'aegis-baseline.json');
      expect([
        config.apk,
        config.aab,
        config.ipa,
        config.probeApk,
        config.probeCertSha256,
        config.iosControlDevice,
        config.iosJailbreakDevice,
        config.iosResignedIpa,
        config.iosSimulator,
        config.iosSimulatorApp,
        config.iosSimulatorFlavor,
        config.iosSimulatorTarget,
        config.iosXcodeProject,
        config.iosXcodeScheme,
      ], everyElement(isNull));
      expect(config.iosXcodeConfiguration, 'Release');

      final again = await aegis(['init', dir.path, '--profile', 'l1']);
      expect(again.exitCode, 2);
      expect(
          await aegis(['init', dir.path, '--profile', 'l1', '--force'])
              .then((r) => r.exitCode),
          0);
      expect(AegisConfig.load(dir.path).profile.toString(), 'L1');
    });

    test(
        'unfilled init placeholders allow source audits and request missing IPA paths',
        () async {
      final dir = project();
      expect(
          (await aegis(['init', dir.path, '--profile', 'l1', '--lang', 'en']))
              .exitCode,
          0);
      final run = await aegis([
        'run',
        dir.path,
        '--mode',
        'code',
        '--offline',
        '-f',
        'json',
        '-o',
        p.join(dir.path, 'report')
      ]);
      expect(run.exitCode, 0, reason: '${run.stdout}${run.stderr}');
      expect(
          jsonDecode(File(p.join(dir.path, 'report.json')).readAsStringSync())[
              'binary'],
          isNull);
      final ipa = await aegis(['run', dir.path, '--mode', 'ipa']);
      expect(ipa.exitCode, 2);
      expect(ipa.stderr, contains("needs the file's path in aegis.yaml"));
      expect(ipa.stderr, isNot(contains('File not found')));
    });

    test('rejects an unknown profile', () async {
      final r = await aegis(['init', project().path, '--profile', 'bank-ish']);
      expect(r.exitCode, 2);
    });
  });

  group('aegis run', () {
    test('run requires an explicit mode without a terminal, even with a file',
        () async {
      final dir = project();
      File(p.join(dir.path, 'aegis.yaml'))
          .writeAsStringSync('apk: missing.apk\n');
      for (final extra in [
        <String>[],
        ['--apk', 'test/fixtures/apk/secure.apk']
      ]) {
        final r = await aegis(
            ['run', dir.path, ...extra, '--lang', 'en', '--offline']);
        expect(r.exitCode, 2);
        expect(r.stderr, contains('Select a mode explicitly'));
        expect(r.stderr, contains('--mode code'));
        expect(r.stderr, contains('--mode ipa'));
        expect(
            File(p.join(dir.path, 'build', 'aegis-report.html')).existsSync(),
            isFalse);
        expect(r.stdout, isNot(contains('Resilience probe')));
      }
    });

    test('all is rejected and run help lists only the four supported modes',
        () async {
      final r = await aegis(['run', project().path, '--mode', 'all']);
      expect(r.exitCode, 2);
      expect(r.stderr, contains('all'));
      final help = await aegis(['run', '--help']);
      expect(help.exitCode, 0);
      expect(help.stdout, contains('--mode code|apk|aab|ipa'));
      expect(help.stdout, isNot(contains('--mode all')));
      expect(help.stdout, contains('Without --mode'));
    });

    test(
        'run rejects explicit artifact options conflicting with the chosen mode',
        () async {
      final dir = project();
      for (final options in [
        ['--mode', 'code', '--apk', 'test/fixtures/apk/secure.apk'],
        ['--mode', 'ipa', '--apk', 'test/fixtures/apk/secure.apk'],
        ['--mode', 'apk', '--ipa', 'missing.ipa'],
      ]) {
        final r = await aegis(
            ['run', dir.path, ...options, '--lang', 'en', '--offline']);
        expect(r.exitCode, 2);
        expect(r.stderr, contains('does not match --mode'));
        expect(
            File(p.join(dir.path, 'build', 'aegis-report.html')).existsSync(),
            isFalse);
      }
    });

    test('code mode writes the HTML report into the project build folder',
        () async {
      final dir = project();
      final r = await aegis(
          ['run', dir.path, '--mode', 'code', '--offline', '--no-color']);
      expect(r.exitCode, isNot(2), reason: '${r.stdout}${r.stderr}');
      expect(File(p.join(dir.path, 'build', 'aegis-report.html')).existsSync(),
          isTrue);
      expect(r.stdout, contains('aegis init'), reason: 'no aegis.yaml yet');
    });

    test('apk mode needs apk: in aegis.yaml, even when an APK is built',
        () async {
      final dir = project();
      put(dir, '$flutterApkDir/app-release.apk',
          bytes: File('test/fixtures/apk/secure.apk').readAsBytesSync());
      final r = await aegis(['run', dir.path, '--mode', 'apk', '--offline']);
      expect(r.exitCode, 2);
      expect(r.stderr, contains('apk: $flutterApkDir/app-release.apk'));
    });

    test('a path in aegis.yaml that does not exist says how to build it',
        () async {
      final dir = project();
      File(p.join(dir.path, 'aegis.yaml'))
          .writeAsStringSync('profile: l1\napk: out/app.apk\n');
      final r = await aegis(['run', dir.path, '--mode', 'apk', '--offline']);
      expect(r.exitCode, 2);
      expect(r.stderr, contains('flutter build apk --release'));
      expect(r.stderr, contains('apk: out/app.apk'));
    });

    test('apk mode audits the selected APK set in aegis.yaml, wherever it is',
        () async {
      final dir = project();
      put(dir, 'dist/my-app-1.2.3.apk',
          bytes: File('test/fixtures/apk/secure.apk').readAsBytesSync());
      File(p.join(dir.path, 'aegis.yaml')).writeAsStringSync(
          'profile: l2+r\nlang: en\napk: dist/my-app-1.2.3.apk\n');
      final r = await aegis([
        'run',
        dir.path,
        '--mode',
        'apk',
        '--offline',
        '--no-color',
        '--no-probe',
        '-f',
        'console,json'
      ]);
      expect(r.exitCode, isNot(2), reason: '${r.stdout}${r.stderr}');
      expect(
          r.stdout,
          contains(
              'auditing the code and ${p.join('dist', 'my-app-1.2.3.apk')}'));
      expect(r.stdout, contains('APK: my-app-1.2.3.apk'));
      expect(r.stdout,
          contains('resilience probe skipped (turned off with --no-probe)'));
      expect(r.stdout, contains('Resilience probe'),
          reason: 'the report says the probe was skipped');
      expect(r.stdout, isNot(contains('aegis init')),
          reason: 'aegis.yaml exists');
      final json = File(p.join(dir.path, 'build', 'aegis-report.json'))
          .readAsStringSync();
      expect(json, contains('"skipped"'));
    });

    test('explicit code mode ignores artifact configuration and built APKs',
        () async {
      final dir = project();
      put(dir, '$flutterApkDir/app-release.apk',
          bytes: File('test/fixtures/apk/secure.apk').readAsBytesSync());
      File(p.join(dir.path, 'aegis.yaml')).writeAsStringSync(
          'profile: l1\nlang: en\napk: missing.apk\nipa: missing.ipa\n');
      final r = await aegis(
          ['run', dir.path, '-m', 'code', '--offline', '--no-color']);
      expect(r.exitCode, isNot(2), reason: '${r.stdout}${r.stderr}');
      expect(r.stdout, isNot(contains('auditing the code and')));
      expect(r.stdout, isNot(contains('Resilience probe')));
    });

    test('aegis probe needs apk:/aab: or a path', () async {
      final dir = project();
      final r = await aegis(['probe', '--project', dir.path]);
      expect(r.exitCode, 2);
      expect(r.stderr, contains('apk: $flutterApkDir/app-release.apk'));
    });

    test('an iOS target selects the configured IPA even when apk: is present',
        () async {
      final dir = project();
      File(p.join(dir.path, 'aegis.yaml'))
          .writeAsStringSync('apk: dist/android.apk\nipa: dist/ios.ipa\n');
      final r = await aegis([
        'probe',
        '--project',
        dir.path,
        '--only',
        'debugger',
        '--ios-control-device',
        '00001234-0001234A3C03401E'
      ]);
      expect(r.exitCode, 2);
      expect(r.stderr,
          contains('File not found: ${p.join(dir.path, 'dist', 'ios.ipa')}'));
    });

    test('plain aegis keeps its CI defaults', () async {
      final dir = project();
      final r = await aegis([dir.path, '--offline', '--no-color']);
      expect(r.exitCode, isNot(2), reason: '${r.stdout}${r.stderr}');
      expect(File(p.join(dir.path, 'build', 'aegis-report.html')).existsSync(),
          isFalse,
          reason: 'only the console report by default');
    });

    test('plain aegis never runs the probe, even with --apk', () async {
      final dir = project();
      final r = await aegis([
        dir.path,
        '--apk',
        'test/fixtures/apk/secure.apk',
        '--offline',
        '--no-color'
      ]);
      expect(r.exitCode, isNot(2), reason: '${r.stdout}${r.stderr}');
      expect(r.stdout, isNot(contains('Resilience probe')));
      expect(r.stdout, isNot(contains('aegis-probe emulator')));
    });
  });
}
