/// GitLab Code Quality report: shown in merge requests on every tier.
library;

import 'dart:convert';

import '../baseline.dart';
import '../ci_path.dart';
import '../engine.dart';
import '../model.dart';

const _severity = {
  Severity.critical: 'blocker',
  Severity.high: 'critical',
  Severity.medium: 'major',
  Severity.low: 'minor',
  Severity.info: 'info',
};

/// The findings that are not in the baseline, as GitLab reads them:
/// https://docs.gitlab.com/ci/testing/code_quality/#code-quality-report-format
///
/// GitLab compares the report of the merge request with the one of the target
/// branch and shows the difference. So findings outside `--changed-since` are
/// in it too: without them GitLab would show them as fixed.
///
/// [prefix] is the project's path in the repository (see [repositoryPrefix]).
/// GitLab needs a file for every finding; [projectFile] stands in for findings
/// about the whole project or inside an artifact.
String renderGitlab(AuditReport r,
    {String prefix = '', String projectFile = 'pubspec.yaml'}) {
  final seen = <String, int>{};
  final out = <Map<String, Object?>>[];
  for (final rule in r.failed) {
    for (final f in rule.findings.where((f) => !f.baselined)) {
      // GitLab keeps one finding of each fingerprint; the baseline's is the
      // same for equal messages in one file.
      final print = Baseline.fingerprint(f);
      final n = seen[print] = (seen[print] ?? 0) + 1;
      final inRepository = isRepositoryFile(f.file);
      final where =
          inRepository || f.location.isEmpty ? '' : ' (${f.location})';
      out.add({
        'description':
            '${rule.meta.id} ${rule.meta.title.en}: ${f.message}$where',
        'check_name': rule.meta.id,
        'fingerprint': n == 1 ? print : '$print-$n',
        'severity': _severity[rule.severityOf(f)],
        'location': {
          'path': '$prefix${inRepository ? f.file : projectFile}',
          'lines': {'begin': inRepository ? f.line ?? 1 : 1},
        },
      });
    }
  }
  return const JsonEncoder.withIndent('  ').convert(out);
}
