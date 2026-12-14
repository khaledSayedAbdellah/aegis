/// Bitbucket Code Insights: a report on the commit, with annotations on the
/// lines, shown in pull requests.
library;

import 'dart:convert';

import '../baseline.dart';
import '../ci_path.dart';
import '../engine.dart';
import '../model.dart';

/// How many annotations Bitbucket takes in one request.
const bitbucketAnnotationLimit = 100;

const _severity = {
  Severity.critical: 'CRITICAL',
  Severity.high: 'HIGH',
  Severity.medium: 'MEDIUM',
  Severity.low: 'LOW',
  Severity.info: 'LOW',
};

String _cut(String s, int length) =>
    s.length <= length ? s : '${s.substring(0, length - 1)}…';

/// The body of `PUT .../commit/{commit}/reports/{id}`. [failing] is whether
/// the audit fails the build.
String renderBitbucketReport(AuditReport r, {bool failing = false}) {
  final count = {
    for (final s in Severity.values)
      s: r.newFailed.fold<int>(
          0,
          (n, rule) =>
              n + rule.newFindings.where((f) => rule.severityOf(f) == s).length)
  };
  final total = count.values.fold(0, (a, b) => a + b);
  final kind = r.changed != null
      ? 'on the changed lines'
      : r.usesBaseline
          ? 'not in the baseline'
          : 'open';
  final details = [
    'Security score ${r.score.value}/100 (${r.score.grade})'
        '${r.provisional ? ', provisional' : ''}.',
    'Findings $kind: $total.',
    if (total > bitbucketAnnotationLimit)
      'The first $bitbucketAnnotationLimit are annotated; all are in the report artifact.',
    if (r.incomplete.isNotEmpty)
      'Checks that could not complete: ${r.incomplete.map((x) => x.meta.id).join(', ')}.',
  ].join(' ');
  return const JsonEncoder.withIndent('  ').convert({
    'title': 'aegis security audit',
    'details': _cut(details, 2000),
    'report_type': 'SECURITY',
    'reporter': 'aegis ${r.version}',
    'result': failing ? 'FAILED' : 'PASSED',
    'data': [
      {
        'title': 'Score',
        'type': 'TEXT',
        'value': '${r.score.value}/100 (${r.score.grade})'
      },
      for (final (title, severity) in const [
        ('Critical', Severity.critical),
        ('High', Severity.high),
        ('Medium', Severity.medium),
        ('Low', Severity.low),
      ])
        {'title': title, 'type': 'NUMBER', 'value': count[severity]},
      if (r.usesBaseline)
        {
          'title': 'Known from the baseline',
          'type': 'NUMBER',
          'value': r.knownFindingCount
        },
    ],
  });
}

/// The body of `POST .../reports/{id}/annotations`: the new findings, the
/// worst first. [prefix] is the project's path in the repository (see
/// [repositoryPrefix]).
String renderBitbucketAnnotations(AuditReport r, {String prefix = ''}) {
  final all = [
    for (final rule in r.newFailed)
      for (final f in rule.newFindings) (rule, f)
  ];
  // Dart's sort may reorder equal elements.
  final order = [for (var i = 0; i < all.length; i++) i]..sort((a, b) {
      final (ruleA, findingA) = all[a];
      final (ruleB, findingB) = all[b];
      final worst = ruleB
          .severityOf(findingB)
          .index
          .compareTo(ruleA.severityOf(findingA).index);
      return worst != 0 ? worst : a.compareTo(b);
    });
  final seen = <String, int>{};
  final out = <Map<String, Object?>>[];
  for (final i in order.take(bitbucketAnnotationLimit)) {
    final (rule, f) = all[i];
    final print = Baseline.fingerprint(f);
    final n = seen[print] = (seen[print] ?? 0) + 1;
    final inRepository = isRepositoryFile(f.file);
    final where = inRepository || f.location.isEmpty ? '' : ' (${f.location})';
    out.add({
      'external_id': 'aegis-$print-$n',
      'annotation_type': 'VULNERABILITY',
      'summary': _cut('${rule.meta.id} ${rule.meta.title.en}', 450),
      'details': _cut('${f.message}$where\n\n${rule.meta.fix.en}', 2000),
      'severity': _severity[rule.severityOf(f)],
      if (inRepository) 'path': '$prefix${f.file}',
      if (inRepository && f.line != null) 'line': f.line,
    });
  }
  return const JsonEncoder.withIndent('  ').convert(out);
}
