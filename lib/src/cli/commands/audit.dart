import 'dart:convert';
import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:args/args.dart';
import 'package:path/path.dart' as p;

import '../../l10n/messages.g.dart';
import '../../probe/ios_target.dart';
import '../../probe/messages.dart';
import '../../ci_path.dart';
import '../../reporters/bitbucket.dart';
import '../../reporters/client.dart';
import '../../reporters/gitlab.dart';
import '../../reporters/pdf.dart';
import '../../rules/ipa_rules.dart';
import '../../rules/registry.dart' show extendedRules;
import '../../rules/runtime_security_rules.dart';
import '../../security/runtime_security.dart';
import '../../rules/probe_rules.dart' show iosProbeRules, probeRules;
import '../../services/android_probe.dart';
import '../arguments.dart';
import '../probe_options.dart';
import '../terminal.dart';
import '../../binary/locate.dart' show flutterApkDir, flutterBundleDir;
import '../../util.dart' show parseMenuChoice;

Future<void> auditCommand(ArgResults root, ArgParser parser) async {
  final run = root.command?.name == 'run';
  final args = run ? root.command! : root;

  if (args['help'] as bool) {
    stdout.writeln(
        'aegis $aegisVersion - security audit for Flutter, React Native, KMP and native Android/iOS apps\n');
    if (run) {
      stdout.writeln(
          'Usage: aegis run [project-path] [--mode code|apk|aab|ipa] [options]\n');
      stdout.writeln(terminalText.runModeHelp);
      stdout.writeln(
          'Audits the project with the settings in aegis.yaml, prints the report and writes');
      stdout.writeln(
          'build/aegis-report.html and opens it (--no-open to skip), plus the score');
      stdout.writeln(
          'and open findings as build/<mode>-<profile>-<date>.pdf (needs Chrome, Edge or Chromium).\n');
      stdout.writeln(
          '--mode apk|aab|ipa audits the file set in aegis.yaml (relative to the project):');
      stdout.writeln('  apk: build/app/outputs/flutter-apk/app-release.apk');
      stdout.writeln('  aab: build/app/outputs/bundle/release/app-release.aab');
      stdout.writeln('  ipa: build/ios/ipa/app.ipa');
      stdout.writeln(
          'Android probes use the Aegis emulators. IPA runtime tests ask for Simulator or device,');
      stdout.writeln(
          'unless ios_target: is set in aegis.yaml or you pass --ios-target simulator|device.');
      stdout.writeln('Use --no-probe for static-only IPA checks.\n');
      stdout.writeln(parser.commands['run']!.usage);
    } else {
      stdout.writeln('Usage:');
      stdout.writeln(
          '  aegis init                  Create aegis.yaml (app type and language) once per project.');
      stdout.writeln(
          '  aegis setup [--yes]         Install the resilience-probe tools once per machine');
      stdout.writeln(
          '                              (what you already have is skipped).');
      stdout.writeln(
          '  aegis doctor                Check those tools without changing anything.');
      stdout.writeln(
          '  aegis run [--mode MODE]     Choose an audit mode: code, apk, aab or ipa.');
      stdout.writeln(
          '  aegis probe                 Only the resilience probe on the configured APK, AAB or IPA.');
      stdout.writeln(
          '  aegis fix RULE | --all      Fix a rule\'s findings, or all that can be fixed, after showing the change.');
      stdout.writeln(
          '  aegis [project-path] [options]   Full control, for CI.\n');
      stdout.writeln(parser.usage);
    }
    return;
  }
  if (args['version'] as bool) {
    stdout.writeln('aegis $aegisVersion');
    return;
  }
  if (args['list-rules'] as bool) {
    _listRules();
    return;
  }

  if (args.rest.length > 1) {
    stderr.writeln('aegis audits one project at a time, and got '
        '${args.rest.length}: ${args.rest.join(', ')}. Run it once for each.');
    exit(2);
  }
  final path = args.rest.isEmpty ? '.' : args.rest.first;

  AegisConfig config;
  try {
    config = AegisConfig.load(p.absolute(path));
  } on FormatException catch (e) {
    stderr.writeln(e.message);
    exit(2);
  }
  for (final warning in [...config.warnings, ..._unknownRules(config)]) {
    stderr.writeln('aegis: $warning');
  }

  final profileArg = args['profile'] as String?;
  if (profileArg != null) {
    final profile = ProfileSet.tryParse(profileArg);
    if (profile == null) {
      stderr.writeln(
          'Unknown profile "$profileArg". Use l1, l2, l1+r, l2+r or a preset like banking.');
      exit(2);
    }
    config = config.copyWith(profile: profile);
  }
  if (args['lang'] != null) {
    config = config.copyWith(lang: args['lang'] as String);
  } else if (run && !config.langSet) {
    config = config.copyWith(lang: systemLang());
  }
  final failOnArg = args['fail-on'] as String?;
  if (failOnArg == 'none') {
    config = config.copyWith(clearFailOn: true);
  } else if (Severity.tryParse(failOnArg) case final failOn?) {
    config = config.copyWith(failOn: failOn);
  }
  final minScoreArg = (args['min-score'] as String?)?.trim();
  if (minScoreArg == 'none') {
    config = config.copyWith(clearMinScore: true);
  } else if (minScoreArg != null) {
    final v = int.tryParse(minScoreArg);
    if (v == null || v < 0 || v > 100) {
      stderr.writeln('--min-score must be a whole number from 0 to 100, '
          'or none; got "$minScoreArg".');
      exit(2);
    }
    config = config.copyWith(minScore: v);
  }

  var mode = args['mode'] as String? ?? (run ? config.mode : null);
  if (run && mode == null) {
    final text = terminalText;
    if (!stdin.hasTerminal) {
      stderr.writeln(text.runModeRequired);
      exit(2);
    }
    stdout.writeln(text.runChooseMode);
    for (var i = 0; i < auditModes.length; i++) {
      stdout.writeln('  ${i + 1}) ${auditModes[i]}');
    }
    while (mode == null) {
      stdout.write(text.runModePrompt);
      String? answer;
      try {
        answer =
            stdin.readLineSync(encoding: const Utf8Codec(allowMalformed: true));
      } catch (_) {}
      if (answer == null ||
          ['q', 'quit', 'cancel'].contains(answer.trim().toLowerCase())) {
        stdout.writeln(Msg(terminalLang).cancelled);
        exit(1);
      }
      final choice = parseMenuChoice(answer, auditModes.length);
      final name = answer.trim().toLowerCase();
      mode = choice != null
          ? auditModes[choice - 1]
          : auditModes.contains(name)
              ? name
              : null;
      if (mode == null) stdout.writeln(text.runInvalidMode);
    }
  }

  var apkPath = args['apk'] as String?;
  var ipaPath = args['ipa'] as String?;
  if (apkPath != null && ipaPath != null) {
    stderr.writeln('Use one of --apk or --ipa.');
    exit(2);
  }
  if (run &&
      (mode == 'code' && (apkPath != null || ipaPath != null) ||
          mode == 'ipa' && apkPath != null ||
          mode != 'ipa' && ipaPath != null)) {
    stderr.writeln(terminalText.runModeConflict(mode: mode));
    exit(2);
  }
  if (run && apkPath == null && ipaPath == null) {
    // The file comes from aegis.yaml only: build names and folders change
    // between projects and flavors, so aegis never guesses one from build/.
    final key = switch (mode) {
      'apk' => 'apk',
      'aab' => 'aab',
      'ipa' => 'ipa',
      _ => null,
    };
    final value = switch (key) {
      'apk' => config.apk,
      'aab' => config.aab,
      'ipa' => config.ipa,
      _ => null,
    };
    if (value != null) {
      final resolved = AegisConfig.resolve(p.absolute(path), value)!;
      if (!File(resolved).existsSync()) {
        final build = File(p.join(path, 'pubspec.yaml')).existsSync()
            ? 'flutter build ${key == 'aab' ? 'appbundle' : key} --release'
            : 'your Gradle or Xcode build';
        stderr.writeln('File not found: $resolved');
        stderr.writeln(
            '(from "$key: $value" in aegis.yaml). Build it ($build) or fix the path.');
        exit(2);
      }
      if (key == 'ipa') {
        ipaPath = resolved;
      } else {
        apkPath = resolved;
      }
      stdout.writeln(
          'aegis: auditing the code and ${p.relative(resolved, from: path)}');
    } else if (mode == 'apk' || mode == 'aab' || mode == 'ipa') {
      final example = switch (mode) {
        'apk' => '$flutterApkDir/app-release.apk',
        'aab' => '$flutterBundleDir/release/app-release.aab',
        _ => 'build/ios/ipa/app.ipa',
      };
      stderr.writeln(
          '--mode $mode needs the file\'s path in aegis.yaml, relative to the project, e.g.:');
      stderr.writeln('  $mode: $example');
      exit(2);
    }
    if (config.file == null) {
      stdout.writeln(
          'aegis: no aegis.yaml, using profile ${config.profile}. Run "aegis init" to set your app type.');
    }
  }
  final artifact = ipaPath ?? apkPath;
  if (artifact != null && !File(artifact).existsSync()) {
    stderr.writeln('File not found: $artifact');
    exit(2);
  }

  var iosTarget = parseIosTarget(args['ios-target'] as String?);
  if (run && iosTarget != null && mode != 'ipa') {
    stderr.writeln(terminalText.iosTargetIpaOnly);
    exit(2);
  }
  if (run && ipaPath != null && args['probe'] as bool) {
    final text = terminalText;
    if (iosTarget == null && config.iosTarget != null) {
      try {
        iosTarget = iosSelection(args, config, p.absolute(path)).target;
      } on FormatException {
        stderr.writeln(text.iosTargetConflict);
        exit(2);
      }
    }
    if (iosTarget == null) {
      if (!stdin.hasTerminal) {
        stderr.writeln(text.iosTargetRequired);
        exit(2);
      }
      stdout.writeln(text.iosChooseTarget);
      stdout.writeln('  1) iOS Simulator');
      stdout.writeln('  2) ${text.iosDeviceLabel}');
      while (iosTarget == null) {
        stdout.write(text.iosTargetPrompt);
        String? answer;
        try {
          answer = stdin.readLineSync(
              encoding: const Utf8Codec(allowMalformed: true));
        } catch (_) {}
        if (answer == null ||
            ['q', 'quit', 'cancel'].contains(answer.trim().toLowerCase())) {
          stdout.writeln(Msg(terminalLang).cancelled);
          exit(1);
        }
        iosTarget = parseIosTarget(answer);
        if (iosTarget == null) stdout.writeln(text.iosInvalidTarget);
      }
    }
    try {
      iosSelection(args, config, p.absolute(path), target: iosTarget);
    } on FormatException {
      stderr.writeln(text.iosTargetConflict);
      exit(2);
    }
    stdout.writeln(text.iosTargetSelected(
        target: iosTarget == IosTarget.simulator
            ? 'iOS Simulator'
            : text.iosDeviceLabel));
  }

  final baselineArg = args['baseline'] as String?;
  final baselineFile =
      baselineArg ?? p.join(path, config.baseline ?? defaultBaselineFile);
  final updateBaseline = args['update-baseline'] as bool;
  Baseline? baseline;
  if (!updateBaseline && !(args['ignore-baseline'] as bool)) {
    if (File(baselineFile).existsSync()) {
      try {
        baseline = Baseline.load(baselineFile);
      } on FormatException catch (e) {
        stderr.writeln(e.message);
        exit(2);
      }
    } else if (baselineArg != null) {
      stderr.writeln(
          'Baseline not found: $baselineArg (create it with --update-baseline)');
      exit(2);
    }
  }

  // `aegis run` with an app runs the resilience probe first; its results are
  // rules AEG-R01..R04 in the same report. Plain `aegis` (CI) never does.
  ProbeOutcome? probe;
  if (run && artifact != null) {
    final outcome = (args['probe'] as bool)
        ? ipaPath != null
            ? await runConfiguredIosProbe(
                ipaPath, args, config, p.absolute(path), target: iosTarget)
            : await runAndroidProbe(apkPath!,
                log: logProbe,
                onRunning: announceAndroidProbe,
                config: config,
                projectRoot: p.absolute(path),
                signedApk: args['probe-apk'] as String?,
                expectedSigner: args['probe-cert-sha256'] as String?,
                rootAvd: args['root-avd'] as String?,
                controlAvd: args['control-avd'] as String?)
        : ProbeOutcome.skipped(En.aegisTurnedOffWithNoProbe,
            skippedAr: Ar.aegisTurnedOffWithNoProbe, requested: false);
    probe = outcome;
    if (outcome.skipped != null) {
      stdout.writeln(terminalText.aegisAegisResilienceProbeSkippedStaticChecks(
          value1: outcome.skippedOf(terminalLang)));
    }
  }

  // The scenario runs a command and tools named by the project's aegis.yaml, so
  // `enabled: true` in that file is not consent: the caller must also ask here.
  final runScenario =
      (args['probe'] as bool) && (args['runtime-scenario'] as bool);
  if (run &&
      artifact != null &&
      !runScenario &&
      config.runtimeSecurity['enabled'] == true) {
    stdout.writeln(
        'aegis: runtime_security is enabled in aegis.yaml but was not run. '
        'Pass --runtime-scenario to execute its command.');
  }
  final runtimeSecurity = run && artifact != null
      ? await runRuntimeSecurity(artifact, p.absolute(path), config,
          platform: ipaPath == null
              ? 'android'
              : iosTarget == IosTarget.simulator
                  ? 'ios-simulator'
                  : 'ios-device',
          enabled: runScenario,
          log: stdout.writeln)
      : null;

  ChangedLines? changed;
  final since = args['changed-since'] as String?;
  if (since != null && since.trim().isNotEmpty) {
    try {
      changed = ChangedLines.load(p.absolute(path), since.trim());
    } on FormatException catch (e) {
      stderr.writeln('aegis: ${e.message}');
      exit(2);
    } on ProcessException {
      stderr.writeln('aegis: --changed-since needs git on the PATH.');
      exit(2);
    }
    if (changed.note != null) stderr.writeln('aegis: ${changed.note}');
  }

  final AuditReport report;
  try {
    report = await runAudit(path,
        changed: changed,
        config: config,
        offline: args['offline'] as bool,
        pubGet: args['pub-get'] as bool,
        apkPath: apkPath,
        ipaPath: ipaPath,
        baseline: baseline,
        probe: probe,
        runtimeSecurity: runtimeSecurity);
  } on FileSystemException catch (e) {
    stderr.writeln('${e.message}: ${e.path}');
    if (artifact == null) {
      stderr.writeln(
          'Tip: use --apk <file> or --ipa <file> to audit a binary without source.');
    }
    exit(2);
  } on FormatException catch (e) {
    stderr.writeln('Could not read ${artifact ?? 'the file'}: ${e.message}');
    exit(2);
  }

  final strictFailure = (args['strict'] as bool) && !report.complete;
  if (updateBaseline && !report.complete) {
    stderr.writeln('aegis: audit incomplete; baseline was not updated.');
    final ids = report.incomplete.map((r) => r.meta.id).join(', ');
    if (ids.isNotEmpty) {
      stderr.writeln('aegis: incomplete checks: $ids. The report says what '
          'each one could not read; fix or exclude that input in aegis.yaml.');
    }
    exit(2);
  }
  if (updateBaseline) {
    final b = Baseline.fromResults(report.results);
    final file = File(baselineFile);
    _writeOrExit(file, b.toJsonString());
    stdout.writeln(
        'Baseline: ${b.total} findings (${b.entries.length} entries) written to ${file.path}');
    stdout.writeln(
        'Commit this file. From now on, only new findings trigger --fail-on.');
    exit(0);
  }

  final failing = strictFailure ||
      (config.failOn != null && report.countAtLeast(config.failOn!) > 0) ||
      (config.minScore != null && report.score.value < config.minScore!);

  final formats = (args['format'] as List<String>).toSet();
  // `aegis run` writes into the audited project's build/ folder.
  final output = run && !args.wasParsed('output')
      ? p.join(path, 'build', 'aegis-report')
      : args['output'] as String;
  final lang = config.lang;
  final written = <String>[];

  void write(String ext, String content) {
    final file = File('$output.$ext');
    _writeOrExit(file, content);
    written.add(file.path);
  }

  if (formats.contains('json')) write('json', renderJson(report));
  if (formats.contains('sarif')) {
    write('sarif', renderSarif(report, projectFile: _projectFile(path)));
  }
  if (formats.contains('md')) write('md', renderMarkdown(report, lang: lang));
  if (formats.contains('html')) write('html', renderHtml(report, lang: lang));
  if (formats.contains('gitlab')) {
    write(
        'gitlab.json',
        renderGitlab(report,
            prefix: repositoryPrefix(path), projectFile: _projectFile(path)));
  }
  if (formats.contains('bitbucket')) {
    write('bitbucket-report.json',
        renderBitbucketReport(report, failing: failing));
    write('bitbucket-annotations.json',
        renderBitbucketAnnotations(report, prefix: repositoryPrefix(path)));
  }
  final reportMode = mode ??
      (ipaPath != null
          ? 'ipa'
          : apkPath == null
              ? 'code'
              : apkPath.toLowerCase().endsWith('.aab')
                  ? 'aab'
                  : 'apk');
  if (formats.contains('pdf')) {
    final pdf = p.join(p.dirname(output),
        pdfReportName(reportMode, report.profile, report.generatedAt));
    final browser = findPdfBrowser();
    final problem = browser == null
        ? 'no Chrome, Edge or Chromium found; install one or set AEGIS_BROWSER '
            'to a Chromium-based browser'
        : await writePdfReport(
                renderHtml(report, lang: lang, compact: true), pdf, browser)
            .catchError((Object e) => '$e',
                test: (e) => e is FileSystemException);
    if (problem == null) {
      written.add(pdf);
    } else {
      stderr.writeln('aegis: PDF report not written: $problem.');
    }
  }
  if (config.clientReport) {
    written.add(
        await _writeClientReport(report, p.dirname(output), reportMode, lang));
  }
  if (formats.contains('console')) {
    final color = (args['color'] as bool) &&
        stdout.hasTerminal &&
        stdout.supportsAnsiEscapes;
    stdout.write(ConsoleReporter(
            lang: terminalLang, color: color, verbose: args['verbose'] as bool)
        .render(report));
  }
  if (formats.contains('azure')) {
    stdout.write(renderAzure(report, failOn: config.failOn, failing: failing));
  }
  for (final w in written) {
    stdout.writeln('Report: $w');
  }
  if (run &&
      (args['open'] as bool) &&
      formats.contains('html') &&
      stdout.hasTerminal) {
    await _openInBrowser('$output.html');
  }

  var code = 0;
  if (config.failOn != null && report.countAtLeast(config.failOn!) > 0) {
    stderr.writeln(report.usesBaseline
        ? 'aegis: new findings (not in the baseline) at or above "${config.failOn!.name}" found.'
        : 'aegis: findings at or above "${config.failOn!.name}" found.');
    code = 1;
  }
  if (config.minScore != null && report.score.value < config.minScore!) {
    stderr.writeln(
        'aegis: score ${report.score.value} is below the minimum ${config.minScore}.');
    code = 1;
  }

  if (report.incomplete.isNotEmpty) {
    stderr.writeln(
        'aegis: incomplete checks: ${report.incomplete.map((r) => r.meta.id).join(', ')}.');
  }
  if (report.incomplete.isEmpty && report.probe?.incomplete == true) {
    stderr.writeln('aegis: resilience probe incomplete.');
  }
  if (!report.results.any((rule) => rule.counts)) {
    stderr.writeln('aegis: no checks completed.');
  }
  if (strictFailure) {
    stderr.writeln('aegis: audit incomplete (--strict).');
    exit(2);
  }
  exit(code);
}

/// Writes the report of `client_report: true` into [folder]: a PDF, or the
/// same page as HTML when no browser can print it. Returns its path.
Future<String> _writeClientReport(
    AuditReport report, String folder, String mode, String lang) async {
  String name(String extension) => p.join(folder,
      clientReportName(mode, report.profile, report.generatedAt, extension));
  final html = renderClientReport(report, lang: lang);
  final browser = findPdfBrowser();
  final problem = browser == null
      ? 'no Chrome, Edge or Chromium found; install one or set AEGIS_BROWSER '
          'to a Chromium-based browser'
      : await writePdfReport(html, name('pdf'), browser).catchError(
          (Object e) => '$e',
          test: (e) => e is FileSystemException);
  if (problem == null) return name('pdf');
  stderr.writeln('aegis: client report written as HTML: $problem.');
  _writeOrExit(File(name('html')), html);
  return name('html');
}

/// Writes [content] to [file] and its folders, or says why it can't and
/// exits with code 2: a path that can't be written is wrong usage, not a
/// crash.
void _writeOrExit(File file, String content) {
  try {
    file.parent.createSync(recursive: true);
    file.writeAsStringSync(content);
  } on FileSystemException catch (e) {
    final why = e.osError?.message ?? e.message;
    stderr.writeln('aegis: Could not write ${file.path}: $why.');
    exit(2);
  }
}

/// The file that stands for the whole project where a report needs one.
String _projectFile(String path) => const [
      'pubspec.yaml',
      'package.json',
      'settings.gradle.kts',
      'settings.gradle',
      'Podfile',
      'README.md',
    ].firstWhere((f) => File(p.join(path, f)).existsSync(),
        orElse: () => 'aegis.yaml');

/// Every built-in rule, whatever it reads.
final everyRule = [
  ...allRules,
  ...apkRules,
  ...ipaRules,
  ...probeRules,
  ...iosProbeRules,
  ...extendedRules,
  ...runtimeSecurityRules
];

/// `rules:` and `ignore:` entries that change nothing: a typo, or a rule that was removed.
/// The audit only gets stricter without them, so they are not an error.
List<String> _unknownRules(AegisConfig config) {
  final known = {
    for (final r in everyRule) r.meta.id,
    for (final r in config.customRules) r.id,
  };
  return [
    for (final id in {
      ...config.disabledRules,
      ...config.severityOverrides.keys
    })
      if (!known.contains(id))
        'aegis.yaml: rules: there is no rule "$id"; the entry is ignored.',
    for (final id in config.exceptions.keys)
      if (!known.contains(id))
        'aegis.yaml: ignore: there is no rule "$id"; the entry is ignored.'
  ];
}

void _listRules() {
  final seen = <String>{};
  for (final r in everyRule) {
    final m = r.meta;
    if (!seen.add(m.id)) continue;
    final profiles = m.profiles.map((x) => x.name.toUpperCase()).join('/');
    stdout.writeln(
        '${m.id.padRight(8)} ${m.severity.name.padRight(8)} ${profiles.padRight(9)} '
        '${m.title.of(terminalLang)}  [${m.masvs.join(', ')}]');
  }
}

Future<void> _openInBrowser(String file) async {
  final path = p.absolute(file);
  try {
    if (Platform.isMacOS) {
      await Process.run('open', [path]);
    } else if (Platform.isWindows) {
      await Process.run('cmd', ['/c', 'start', '', path]);
    } else {
      await Process.run('xdg-open', [path]);
    }
  } catch (_) {
    stdout.writeln('Open $path in a browser.');
  }
}
