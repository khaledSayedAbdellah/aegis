import 'dart:convert';
import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:args/args.dart';
import 'package:path/path.dart' as p;

import '../../fix/auto_fix.dart';
import '../../fix/fixer.dart';
import '../../probe/messages.dart' show yesAnswers;
import '../arguments.dart';
import '../terminal.dart';
import 'audit.dart' show everyRule;

const _usage = 'Usage: aegis fix RULE [RULE ...] [options]\n'
    '       aegis fix --all [options]\n';

Future<int> fixCommand(ArgResults args) async {
  if (args['help'] as bool) {
    stdout.writeln(_usage);
    stdout.writeln(
        'Run it in the project folder. Shows the change and what it may affect, asks, writes it, and\n'
        'audits again. When a finding is still there or a new one appears, the files are put back.\n'
        'It is meant for your machine: in CI the change is lost with the runner. Without a terminal\n'
        'nothing is written unless --apply is given.\n');
    stdout.writeln('Rules with an automatic fix:');
    _listFixes(stdout);
    stdout.writeln('\n${fixParser().usage}');
    return 0;
  }
  final all = args['all'] as bool;
  final ids = {for (final a in args.rest) a.toUpperCase()};
  if (all == ids.isNotEmpty) {
    stderr.writeln(all
        ? 'Use --all or rule ids, not both.'
        : 'Say what to fix: a rule id such as AEG-A02, or --all.');
    stderr.writeln('\n$_usage');
    stderr.writeln('Rules with an automatic fix:');
    _listFixes(stderr);
    return 2;
  }

  final root = p.normalize(p.absolute(args['project'] as String));
  AegisConfig config;
  try {
    config = AegisConfig.load(root);
  } on FormatException catch (e) {
    stderr.writeln(e.message);
    return 2;
  }
  final profileArg = args['profile'] as String?;
  if (profileArg != null) {
    final profile = ProfileSet.tryParse(profileArg);
    if (profile == null) {
      stderr.writeln(
          'Unknown profile "$profileArg". Use l1, l2, l1+r, l2+r or a preset like banking.');
      return 2;
    }
    config = config.copyWith(profile: profile);
  }
  final customIds = {for (final r in config.customRules) r.id.toUpperCase()};
  for (final id in ids) {
    if (_metaOf(id) != null || customIds.contains(id)) continue;
    stderr.writeln('There is no rule "$id". See aegis --list-rules.');
    if (Directory(args.rest.firstWhere((a) => a.toUpperCase() == id))
        .existsSync()) {
      stderr.writeln('To fix another project, use --project.');
    }
    return 2;
  }

  var complete = true;
  for (final id in ids.where((id) => !autoFixes.containsKey(id))) {
    complete = false;
    stdout.writeln('$id has no automatic fix.');
    final fix = _metaOf(id)?.fix.of(terminalLang) ??
        config.customRules.firstWhere((r) => r.id.toUpperCase() == id).fix;
    stdout.writeln('  What to do: $fix');
  }
  final wanted =
      all ? autoFixes.keys.toSet() : ids.where(autoFixes.containsKey).toSet();
  if (wanted.isEmpty) return 1;
  // A rule asked for by name is looked at even when the profile leaves it out.
  if (!all &&
      wanted.any((id) => !config.profile.includesAny(_metaOf(id)!.profiles))) {
    config = config.copyWith(
        profile: ProfileSet(config.profile.base, resilience: true));
  }

  stdout.writeln('aegis: auditing the code...');
  final AuditReport report;
  final FixPlan plan;
  try {
    report = await auditForFix(root, config);
    plan = FixPlan.of(report, wanted);
  } on FileSystemException catch (e) {
    stderr.writeln('${e.message}: ${e.path}');
    stderr.writeln('Run it in the project folder, or use --project.');
    return 2;
  }

  if (!all) {
    for (final id in wanted) {
      final r = report.results.where((r) => r.meta.id == id).firstOrNull;
      final why = _nothingToFix(r);
      if (why == null) continue;
      stdout.writeln('$id: $why');
      if (r?.status == RuleStatus.incomplete) complete = false;
    }
  }
  for (final (:ruleId, :reason) in plan.left) {
    stdout.writeln('$ruleId is left for you. $reason.');
    if (!all) complete = false;
  }
  if (plan.files.isEmpty) {
    if (all) stdout.writeln('Nothing to fix automatically.');
    return complete ? 0 : 1;
  }

  final color = (args['color'] as bool) &&
      stdout.hasTerminal &&
      stdout.supportsAnsiEscapes;
  stdout.write(describe(plan, color: color));
  final blocked = [
    for (final f in plan.files)
      if (f.notInGit != null) '${f.path} ${f.notInGit}'
  ];

  if (args['apply'] as bool) {
    if (blocked.isNotEmpty && !(args['allow-dirty'] as bool)) {
      stderr.writeln('\nNothing was written, because git could not undo it:');
      blocked.forEach(stderr.writeln);
      stderr.writeln('Commit first, or add --allow-dirty.');
      return 1;
    }
  } else {
    String? answer;
    if (stdin.hasTerminal) {
      stdout.writeln();
      for (final b in blocked) {
        stdout.writeln('Note: $b.');
      }
      stdout.write('Write this change? [y/N] ');
      try {
        answer =
            stdin.readLineSync(encoding: const Utf8Codec(allowMalformed: true));
      } catch (_) {}
    }
    if (answer == null) {
      // Nobody to ask: a pipe, CI, or /dev/null, which counts as a terminal.
      stdout.writeln('\nNothing was written. Add --apply to write it.');
      return complete ? 0 : 1;
    }
    if (!yesAnswers.contains(answer.trim().toLowerCase())) {
      stdout.writeln('Nothing was written.');
      return 1;
    }
  }

  stdout.writeln('\naegis: writing it and auditing again...');
  final problem = await plan.apply(() => auditForFix(root, config));
  if (problem != null) {
    stderr.writeln('Nothing is changed: $problem');
    if (plan.fixed.length > 1) {
      stderr.writeln('Try the rules one by one: '
          '${plan.fixed.map((r) => 'aegis fix ${r.meta.id}').join(', ')}.');
    }
    return 1;
  }
  stdout.writeln('Fixed ${plan.fixed.map((r) => r.meta.id).join(', ')}. '
      'No new findings. Changed: ${plan.files.map((f) => f.path).join(', ')}.');
  return complete ? 0 : 1;
}

RuleMeta? _metaOf(String id) =>
    everyRule.map((r) => r.meta).where((m) => m.id == id).firstOrNull;

void _listFixes(IOSink out) {
  for (final id in autoFixes.keys) {
    out.writeln('  $id  ${_metaOf(id)!.title.of(terminalLang)}');
  }
}

/// Why a rule asked for by name has no finding, or null when it has some.
String? _nothingToFix(RuleResult? r) => switch (r?.status) {
      RuleStatus.failed => null,
      RuleStatus.passed => r!.suppressed > 0
          ? 'nothing to fix; its findings are accepted or excluded.'
          : 'nothing to fix.',
      RuleStatus.disabled => 'turned off or accepted in aegis.yaml.',
      RuleStatus.evidenceOnly ||
      RuleStatus.incomplete =>
        'no verdict. ${r!.noteOf(terminalLang) ?? ''}',
      _ => 'does not apply to this project.',
    };

/// The rules, what each fix may affect, and the lines that change.
String describe(FixPlan plan, {bool color = false}) {
  // Project text: a control character could hide part of the change.
  String clean(String s) =>
      s.replaceAll(RegExp(r'[\x00-\x08\x0B-\x1F\x7F-\x9F]'), '');
  String paint(String code, String s) => color ? '\x1B[${code}m$s\x1B[0m' : s;
  final b = StringBuffer();
  for (final r in plan.fixed) {
    b.writeln('\n${r.meta.id}  ${r.meta.title.of(terminalLang)}');
    b.writeln('  May affect: ${autoFixes[r.meta.id]!.mayAffect}');
  }
  for (final f in plan.files) {
    b.writeln('\n${clean(f.path)}');
    for (final h in f.diff) {
      b.writeln('  line ${h.line}');
      for (final l in h.removed) {
        b.writeln(paint('31', '  - ${clean(l)}'));
      }
      for (final l in h.added) {
        b.writeln(paint('32', '  + ${clean(l)}'));
      }
    }
  }
  return b.toString();
}
