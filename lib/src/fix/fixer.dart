/// Plans the fixes of a project, writes them, and takes them back when the
/// next audit is not better.
library;

import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;

import '../config.dart';
import '../engine.dart';
import '../model.dart';
import '../project.dart';
import 'auto_fix.dart';
import 'text_edit.dart';

/// One file and everything that changes in it.
class FilePatch {
  FilePatch(this.path, this.file, this._bytes, this.text);

  /// Relative to the project root, as findings name it.
  final String path;
  final File file;

  /// The file as it was read, to notice a change and to undo ours.
  final List<int> _bytes;
  final String text;
  final List<TextEdit> edits = [];

  List<DiffHunk> get diff => diffOf(text, edits);

  static const _bom = [0xEF, 0xBB, 0xBF];

  /// The new bytes. A byte order mark stays: reading the text drops it.
  List<int> get _fixed => [
        if (_bytes.length >= 3 &&
            _bytes[0] == _bom[0] &&
            _bytes[1] == _bom[1] &&
            _bytes[2] == _bom[2])
          ..._bom,
        ...utf8.encode(applyEdits(text, edits)),
      ];

  /// Whether the file on disk is still the one that was read.
  bool get unchanged {
    final now = file.readAsBytesSync();
    if (now.length != _bytes.length) return false;
    for (var i = 0; i < now.length; i++) {
      if (now[i] != _bytes[i]) return false;
    }
    return true;
  }

  void write() => file.writeAsBytesSync(_fixed, flush: true);
  void undo() => file.writeAsBytesSync(_bytes, flush: true);

  /// Why git could not bring the file back after a change, or null.
  late final String? notInGit = _notInGit();

  String? _notInGit() {
    final ProcessResult r;
    try {
      r = Process.runSync(
          'git',
          [
            '--literal-pathspecs', '-C', p.dirname(file.path), //
            'status', '--porcelain', '--ignored', '--', p.basename(file.path),
          ],
          stdoutEncoding: utf8,
          stderrEncoding: utf8);
    } on ProcessException {
      return 'is not in git';
    }
    if (r.exitCode != 0) return 'is not in git';
    final state = r.stdout as String;
    if (state.trim().isEmpty) return null;
    return state.startsWith('??') || state.startsWith('!!')
        ? 'is not in git'
        : 'already has uncommitted changes';
  }
}

/// What can be fixed in a project, and what is left for a person.
class FixPlan {
  FixPlan._(this.report);

  /// The audit the plan is made from.
  final AuditReport report;
  final List<FilePatch> files = [];

  /// Rules with at least one change, in the order of the report.
  final List<RuleResult> fixed = [];

  /// Findings the changes must remove.
  final List<Finding> findings = [];

  /// Findings with no safe change: rule id and the reason.
  final List<({String ruleId, String reason})> left = [];

  /// The changes for the findings of [rules] in [report].
  static FixPlan of(AuditReport report, Set<String> rules) {
    final plan = FixPlan._(report);
    final files = <String, FilePatch>{};
    for (final r in report.results) {
      final fix = rules.contains(r.meta.id) ? autoFixes[r.meta.id] : null;
      if (fix == null || r.findings.isEmpty) continue;
      final byFile = <String, List<Finding>>{};
      for (final f in r.findings) {
        if (f.file != null) (byFile[f.file!] ??= []).add(f);
      }
      var changes = false;
      for (final MapEntry(key: path, value: found) in byFile.entries) {
        final FilePatch patch;
        try {
          patch = files[path] ??= _read(report.root, path);
        } on FileSystemException catch (e) {
          plan.left.add((ruleId: r.meta.id, reason: '$path: ${e.message}'));
          continue;
        }
        final (:edits, :problems) = fix.fix(ProjectFile(path, patch.text),
            {for (final f in found) f.line ?? 0});
        for (final (:line, :reason) in problems) {
          final place = line == null ? path : '$path:$line';
          plan.left.add((ruleId: r.meta.id, reason: '$place: $reason'));
        }
        if (edits.isEmpty) continue;
        changes = true;
        patch.edits.addAll(edits);
        final left = {for (final x in problems) x.line};
        plan.findings.addAll(found.where((f) => !left.contains(f.line)));
      }
      if (changes) plan.fixed.add(r);
    }
    plan.files.addAll(files.values.where((f) => f.edits.isNotEmpty));
    return plan;
  }

  static FilePatch _read(String root, String path) {
    final file = File(p.join(root, path));
    final bytes = file.readAsBytesSync();
    return FilePatch(path, file, bytes, utf8.decode(bytes));
  }

  /// Writes the changes and audits again. Returns what is wrong with the
  /// result, after putting every file back, or null when all is well.
  Future<String?> apply(Future<AuditReport> Function() audit) async {
    for (final f in files) {
      if (!f.unchanged) {
        return '${f.path} changed in the meantime. Run the command again.';
      }
    }
    final written = <FilePatch>[];
    String? problem;
    try {
      for (final f in files) {
        written.add(f);
        f.write();
      }
      problem = worse(report, await audit(), fixed: findings);
    } catch (e) {
      problem = '$e';
    }
    if (problem != null) {
      for (final f in written) {
        f.undo();
      }
    }
    return problem;
  }
}

/// What is worse in [after] than in [before], or null. The findings in [fixed]
/// must be gone. Lines are not compared: a change moves them.
String? worse(AuditReport before, AuditReport after,
    {List<Finding> fixed = const []}) {
  Map<(String, String?, String), int> count(Iterable<Finding> findings) {
    final out = <(String, String?, String), int>{};
    for (final f in findings) {
      final key = (f.ruleId, f.file, f.message);
      out[key] = (out[key] ?? 0) + 1;
    }
    return out;
  }

  final had = count(before.results.expand((r) => r.findings));
  final gone = count(fixed);
  final has = count(after.results.expand((r) => r.findings));
  for (final MapEntry(:key, :value) in has.entries) {
    final expected = (had[key] ?? 0) - (gone[key] ?? 0);
    if (value <= expected) continue;
    final (rule, file, message) = key;
    final what = '$rule${file == null ? '' : ' in $file'}: $message';
    return gone.containsKey(key)
        ? 'the change did not fix $what'
        : 'the change brings a new finding, $what';
  }
  Set<String> unfinished(AuditReport r) =>
      {for (final x in r.incomplete) x.meta.id};
  final stuck = unfinished(after).difference(unfinished(before));
  return stuck.isEmpty
      ? null
      : 'after the change ${stuck.join(', ')} cannot be checked any more';
}

/// An audit of [root] for fixing: no network, and no `pub get`.
Future<AuditReport> auditForFix(String root, AegisConfig config) =>
    runAudit(root, config: config, offline: true);
