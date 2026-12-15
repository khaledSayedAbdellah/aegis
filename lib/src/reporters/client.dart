/// A short report for a client or a reviewer: what was audited, the score,
/// the MASVS controls, the open problems, the accepted exceptions and what
/// was not checked. `client_report: true` in aegis.yaml writes it with every
/// audit, as a PDF.
///
/// It has no snippets: they are code, and code can hold secrets.
library;

import 'dart:convert';

import '../engine.dart';
import '../l10n/messages.g.dart';
import '../model.dart';
import '../scoring.dart';
import 'i18n.dart';

/// The file name of the client report: `client-` and the name of the PDF
/// report, with [extension]: `client-apk-L2+R-2026-12-15.pdf`.
String clientReportName(
    String mode, ProfileSet profile, DateTime date, String extension) {
  String two(int v) => v.toString().padLeft(2, '0');
  final day = '${date.year}-${two(date.month)}-${two(date.day)}';
  return 'client-$mode-$profile-$day.$extension';
}

String _e(String s) => const HtmlEscape(HtmlEscapeMode(
      escapeLtGt: true,
      escapeQuot: true,
      escapeApos: true,
    )).convert(s);

/// [sentence], already escaped, with its `\x00` replaced by [ids], each in
/// `<code>`: left to right in an Arabic sentence too.
String _ids(String sentence, List<String> ids, String comma) =>
    sentence.replaceFirst(
        '\x00', ids.map((x) => '<code class="id">${_e(x)}</code>').join(comma));

/// Places listed for one problem; the rest are counted.
const _placesShown = 5;

String renderClientReport(AuditReport r, {String lang = 'en'}) {
  final t = Strings(lang);
  final l = L10n(lang);
  String id(String s) => '<code>${_e(s)}</code>';
  // Rule and control ids stay on one line; paths may wrap.
  String ruleId(String s) => '<code class="id">${_e(s)}</code>';
  final comma = t.ar ? '، ' : ', ';

  // What was audited.
  final bin = r.binary;
  final facts = [
    (t.project, _e(r.projectName)),
    if (bin != null)
      (
        l.clientApp,
        [
          if (bin.packageName != null) id(bin.packageName!),
          if (bin.versionName != null) _e(bin.versionName!),
          '<span class="muted">(${_e(t.binaryKind(bin.kind))}: ${id(bin.file)})</span>',
        ].join(' ')
      ),
    (t.profile, id(r.profile.toString())),
    (l.clientDate, _e(isoDay(r.generatedAt))),
    (l.clientTool, _e('aegis ${r.version}')),
  ];

  // The MASVS controls in scope.
  final controls = StringBuffer();
  for (final c in r.coverage.controls) {
    final (label, css) = switch (c.status) {
      ControlStatus.checked when c.failedRuleIds.isEmpty => (
          l.clientControlPassed,
          'ok'
        ),
      ControlStatus.checked => (l.clientControlFailed, 'bad'),
      ControlStatus.manualOnly => (l.clientControlManual, 'warn'),
      ControlStatus.notCovered => (l.clientControlNotCovered, 'muted'),
    };
    controls.writeln('<tr><td>${ruleId(c.control.id)}</td>'
        '<td>${_e(c.control.text.of(lang))}</td>'
        '<td class="$css">${_e(label)}</td></tr>');
  }

  // Open problems: new and known, most severe first.
  final failed = r.failed.toList();
  final open = StringBuffer();
  for (final res in failed) {
    final places = [
      for (final f in res.findings)
        f.location.isEmpty
            ? _e(l.clientWholeApp)
            : '${id(f.location)}${f.baselined ? ' <span class="muted">(${_e(l.clientKnown)})</span>' : ''}'
    ];
    final shown = places.take(_placesShown).join('<br>');
    final more = places.length > _placesShown
        ? '<br><span class="muted">${_e(l.clientMore(count: places.length - _placesShown))}</span>'
        : '';
    open.writeln('<tr><td><span class="sev sev-${res.severity.name}">'
        '${_e(t.severity(res.severity))}</span></td>'
        '<td><b>${_e(res.meta.title.of(lang))}</b><br>'
        '<span class="muted">${ruleId(res.meta.id)} · ${res.meta.masvs.map(ruleId).join(' · ')}</span></td>'
        '<td>$shown$more</td></tr>');
  }

  // Exceptions: with a reason or an end date they are listed; without, they
  // are counted, so nothing is hidden from the reader.
  final ignored = r.ignored;
  final hidden = r.results.fold<int>(0, (n, x) => n + x.suppressed);
  final hiddenNoNote = hidden - ignored.length;
  final turnedOff = [
    for (final x in r.results)
      if (x.status == RuleStatus.disabled &&
          !ignored.any((i) => i.ruleId == x.meta.id))
        x.meta.id
  ];
  final exceptions = ignored.isEmpty
      ? '<p>${_e(l.clientNoExceptions)}</p>'
      : '<table><tr><th>${_e(l.clientRule)}</th><th>${_e(l.clientWhere)}</th>'
          '<th>${_e(l.clientReason)}</th></tr>'
          '${ignored.map((i) => '<tr><td>${ruleId(i.ruleId)}</td><td>${id(t.ignoredPlace(i))}</td>'
              '<td>${_e(t.ignoredReason(i.note))}<br><span class="muted">${_e(t.ignoredUntil(i.note))}</span></td></tr>').join()}'
          '</table>';

  // What was not checked.
  final uncovered = [
    for (final c in r.coverage.controls)
      if (c.status == ControlStatus.notCovered) c.control.id
  ];
  final notChecked = [
    if (r.incomplete.isNotEmpty)
      '<p>${_e(l.clientIncomplete)}</p><ul>${r.incomplete.map((x) => '<li>${ruleId(x.meta.id)} ${_e(x.meta.title.of(lang))}'
          '${x.noteOf(lang) == null ? '' : ' <span class="muted">— ${_e(x.noteOf(lang)!)}</span>'}</li>').join()}</ul>',
    if (uncovered.isNotEmpty)
      '<p>${_ids(_e(l.clientUncovered(ids: '\x00')), uncovered, comma)}</p>',
    if (r.manual.isNotEmpty)
      '<p>${_e(l.clientManual)}</p><ul>${r.manual.map((m) => '<li>${_e(m.text.of(lang))} <span class="muted">${ruleId(m.masvs)}</span></li>').join()}</ul>',
  ].join('\n');

  final scoreColor = switch (r.score.worst) {
    null || Severity.low || Severity.info => r.provisional ? 'warn' : 'ok',
    Severity.medium => 'warn',
    _ => 'bad',
  };

  return '''<!doctype html>
<html lang="$lang" dir="${t.ar ? 'rtl' : 'ltr'}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${_e(l.clientTitle)} – ${_e(r.projectName)}</title>
<style>
:root{--fg:#1c2330;--muted:#5b6474;--line:#d0d5dd;--soft:#f5f6f8;--ok:#067647;--warn:#b54708;--bad:#b42318;--accent:#3e63dd}
*{box-sizing:border-box}body{margin:0;color:var(--fg);background:#fff;font:14px/1.55 system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif}
main{max-width:820px;margin:0 auto;padding:28px 20px 48px}
h1{font-size:22px;margin:0 0 14px}h2{font-size:16px;margin:28px 0 10px;padding-bottom:4px;border-bottom:1px solid var(--line)}
.muted{color:var(--muted)}.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}
code{font-size:12.5px;direction:ltr;unicode-bidi:isolate;overflow-wrap:anywhere}code.id{white-space:nowrap}
table{width:100%;border-collapse:collapse;margin:6px 0}th,td{text-align:start;vertical-align:top;padding:6px 8px;border-bottom:1px solid var(--line)}th{font-size:12.5px;color:var(--muted);font-weight:600}
.facts td:first-child{color:var(--muted);width:150px}
.notice{border-inline-start:4px solid var(--accent);background:var(--soft);padding:10px 14px;margin:16px 0}
.score{display:flex;gap:16px;align-items:baseline;margin:8px 0}.score b{font-size:40px;line-height:1}
.sev{font-size:11.5px;font-weight:700;padding:2px 8px;border-radius:20px;color:#fff;white-space:nowrap}
.sev-critical{background:#912018}.sev-high{background:#d92d20}.sev-medium{background:#b54708}.sev-low{background:#3e63dd}.sev-info{background:#667085}
ul{padding-inline-start:20px}footer{margin-top:32px;font-size:12.5px;color:var(--muted)}
@page{size:A4;margin:14mm 12mm}
@media print{*{-webkit-print-color-adjust:exact;print-color-adjust:exact}main{max-width:none;padding:0}tr,.notice{break-inside:avoid}h2{break-after:avoid}}
</style>
</head>
<body><main>
<h1>${_e(l.clientTitle)}</h1>
<table class="facts">${facts.map((f) => '<tr><td>${_e(f.$1)}</td><td>${f.$2}</td></tr>').join()}</table>
<div class="notice">${_e(l.clientNotCertificate)}</div>

<h2>${_e(t.score)}</h2>
<div class="score"><b class="$scoreColor">${r.score.value}</b><span class="muted">${_e(l.clientOutOf)} · ${_e(r.score.grade)}</span></div>
${t.band(r.score) == null ? '' : '<p class="muted">${_e(t.band(r.score)!)}</p>'}
${!r.provisional ? '' : '<p class="warn"><b>${_e(l.scoreProvisional)}</b> ${_e(l.scoreProvisionalDetail)}</p>'}

<h2>${_e(l.clientControls)}</h2>
<p class="muted">${_e(t.coverageLine(r.coverage.checked, r.coverage.inScope, r.coverage.percent))}</p>
<table><tr><th>${_e(t.control)}</th><th></th><th>${_e(t.result)}</th></tr>
$controls</table>

<h2>${_e(l.clientOpen(count: failed.length))}</h2>
${failed.isEmpty ? '<p>${_e(l.clientNoOpen)}</p>' : '<table><tr><th>${_e(l.clientSeverity)}</th><th>${_e(l.clientProblem)}</th><th>${_e(l.clientWhere)}</th></tr>\n$open</table>'}

<h2>${_e(l.clientExceptions(count: ignored.length))}</h2>
<p class="muted">${_e(l.clientExceptionsIntro)}</p>
$exceptions
${hiddenNoNote > 0 ? '<p class="warn">${_e(l.clientHiddenNoReason(count: hiddenNoNote))}</p>' : ''}
${turnedOff.isEmpty ? '' : '<p class="warn">${_ids(_e(l.clientTurnedOff(ids: '\x00')), turnedOff, comma)}</p>'}

<h2>${_e(l.clientNotChecked)}</h2>
$notChecked

<footer>${_e(l.clientFooter(version: r.version, date: isoDay(r.generatedAt)))}</footer>
</main></body></html>
''';
}
