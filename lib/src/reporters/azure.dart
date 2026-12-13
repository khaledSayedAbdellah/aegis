/// Azure Pipelines logging commands: one annotation per new finding, shown on
/// the build summary and in the step log.
library;

import '../engine.dart';
import '../model.dart';
import 'i18n.dart';

/// How many findings are annotated before the rest are summarized in one line.
const azureAnnotationLimit = 50;

String _escapeData(String s) =>
    s.replaceAll('%', '%AZP25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');

String _escapeProperty(String s) =>
    _escapeData(s).replaceAll(']', '%5D').replaceAll(';', '%3B');

/// Repository-relative files can be linked; `package:...` and `x.apk!/...`
/// locations cannot.
bool _linkable(String? file) =>
    file != null && !file.startsWith('package:') && !file.contains('!/');

/// Renders `##vso[task.logissue]` lines for findings that are not in the
/// baseline. Findings at or above [failOn] (or high when it is null) are
/// errors, the rest warnings.
///
/// When there are new findings but the run will not fail ([failing] is
/// false), the step is marked "succeeded with issues" so it stands out
/// without breaking the build.
String renderAzure(AuditReport r, {Severity? failOn, bool failing = false}) {
  final b = StringBuffer();
  final threshold = failOn ?? Severity.high;
  var count = 0;
  var skipped = 0;
  for (final res in r.newFailed) {
    for (final f in res.newFindings) {
      final severity = res.severityOf(f);
      final type = severity >= threshold ? 'error' : 'warning';
      if (count >= azureAnnotationLimit) {
        skipped++;
        continue;
      }
      count++;
      final props = <String>['type=$type', 'code=${res.meta.id}'];
      if (_linkable(f.file)) {
        props.add('sourcepath=${_escapeProperty(f.file!)}');
        if (f.line != null) props.add('linenumber=${f.line}');
      }
      final ended = const Strings('en').endedIgnore(f);
      final where =
          f.location.isEmpty || _linkable(f.file) ? '' : ' (${f.location})';
      final text =
          'aegis ${res.meta.id} [${severity.name}] ${res.meta.title.en}: ${f.message}$where'
          '${ended == null ? '' : ' $ended'}';
      b.writeln('##vso[task.logissue ${props.join(';')};]${_escapeData(text)}');
    }
  }
  if (skipped > 0) {
    b.writeln(
        '##vso[task.logissue type=warning;]${_escapeData('aegis: $skipped more findings, see the report artifact.')}');
  }
  if (!r.complete) {
    final ids = r.incomplete.map((r) => r.meta.id).join(', ');
    b.writeln(
        '##vso[task.logissue type=warning;]${_escapeData(ids.isNotEmpty ? 'aegis: incomplete checks ($ids)' : r.probe?.incomplete == true ? 'aegis: resilience probe incomplete' : 'aegis: no checks completed')}');
  }
  if ((r.newFindingCount > 0 || !r.complete) && !failing) {
    b.writeln(
        '##vso[task.complete result=SucceededWithIssues;]aegis reported findings or an incomplete audit');
  }
  return b.toString();
}
