/// Renders a [ProbeReport] for the console, en/ar.
library;

import '../l10n/messages.g.dart';

import 'probe_model.dart';

List<String> probeApkIdentityLines(ProbeReport report, String lang) {
  final identity = report.apkIdentity;
  if (identity == null) return const [];
  final signers = identity.signerSha256.join(', ');
  return [
    L10n(lang).probeReportVerifiedApkSignerSha256(signers: signers),
    if (identity.controlApks.isNotEmpty)
      L10n(lang)
          .probeReportControlApks(value1: identity.controlApks.join(', ')),
    if (identity.rootedApks.isNotEmpty)
      L10n(lang).probeReportRootedApks(value1: identity.rootedApks.join(', ')),
    if (identity.expectedSignerSha256 != null)
      L10n(lang).probeReportTheSignerMatchedTheExpectedFingerprint
    else
      L10n(lang).probeReportNoExpectedSignerFingerprintWasSupplied,
    L10n(lang).probeReportTheInstallableFilesWereSuppliedForThisAab,
  ];
}

/// Marks for operation outcomes, process observations and inconclusive checks.
String probeMark(ProbeStatus s) => switch (s) {
      ProbeStatus.blocked => '✅',
      ProbeStatus.notBlocked => '❌',
      ProbeStatus.inconclusive => '⏸️ ',
    };

/// The check's title in [lang].
String probeCheckTitle(ProbeCheck c, String lang) {
  if (lang != 'ar') return c.title;
  return switch (c.id) {
    'baseline' => Ar.checkBaseline,
    'jailbreak' => Ar.checkJailbreak,
    'ios-debugger' => Ar.checkIosDebugger,
    'ios-hooking' => Ar.checkIosHooking,
    'ios-repackage' => Ar.checkIosRepackage,
    'root' => Ar.checkRoot,
    'debugger' => Ar.checkDebugger,
    'hooking' => Ar.checkHooking,
    'repackage' => Ar.checkRepackage,
    _ => c.title,
  };
}

String _hosts(List<String> hosts) => hosts.length <= 12
    ? hosts.join(', ')
    : '${hosts.take(12).join(', ')}, +${hosts.length - 12}';

/// The network test as one line of the probe's table.
ProbeStatus networkStatus(NetworkTestResult n) => n.accepted
    ? ProbeStatus.notBlocked
    : n.passed
        ? ProbeStatus.blocked
        : ProbeStatus.inconclusive;

/// What the app did with the swapped certificates, in [lang].
String networkEvidence(NetworkTestResult n, String lang) {
  final l = L10n(lang);
  List<String> refused(Map<String, HostOutcome> m) => [
        for (final e in m.entries)
          if (e.value == HostOutcome.refused) e.key
      ];
  final pins = refused(n.trusted), untrusted = refused(n.untrusted);
  return [
    for (final h in n.acceptedUntrusted) l.networkAcceptedUntrusted(host: h),
    for (final h in n.acceptedTrusted) l.networkAcceptedTrusted(host: h),
    if (pins.isNotEmpty) l.networkRefusedPins(hosts: _hosts(pins)),
    if (untrusted.isNotEmpty)
      l.networkRefusedUntrusted(hosts: _hosts(untrusted)),
  ].join(' ');
}

/// What the network test could not decide, or null. On a [simulator] it also
/// says that the tested build is not the one that ships.
String? networkNote(NetworkTestResult n, String lang,
    {required bool simulator}) {
  final l = L10n(lang);
  if (n.problem case final problem?) return problem.of(lang);
  final open = n.undecidedPins;
  final notes = [
    if (n.pinnedHosts.isEmpty)
      l.networkPinsUnset(hosts: _hosts(n.contacted))
    else if (open.isNotEmpty)
      l.networkPinsUndecided(hosts: _hosts(open)),
    if (n.undecidedHosts.isNotEmpty)
      l.networkHostsUndecided(hosts: _hosts(n.undecidedHosts)),
    if (n.unnamed > 0) l.networkSomeUnnamed,
    if (simulator) l.networkSimulatorBuild,
  ];
  return notes.isEmpty ? null : notes.join(' ');
}

String probeResultMark(ProbeResult r) => probeMark(r.observedStatus);

String probeResultTitle(ProbeResult r, String lang) => r.partialStatus == null
    ? probeCheckTitle(r.check, lang)
    : r.check.id == 'jailbreak'
        ? L10n(lang).probeReportJailbreakFileIndicatorsPartialSimulatorTest
        : L10n(lang).probeReportAdHocSigningMetadataChangePartialSimulatorTest;

String? probeNote(ProbeResult r, String lang) =>
    lang == 'ar' ? r.noteAr ?? r.note : r.note;

/// Keep the exercised Simulator verdict distinct from full-device coverage.
String probeSimulatorVerdict(ProbeResult r, String lang) =>
    switch (r.partialStatus) {
      ProbeStatus.blocked => L10n(lang).probeReportPartialObservationAppReacted,
      ProbeStatus.notBlocked => r.check.id == 'jailbreak'
          ? L10n(lang).simulatorJailbreakNotBlocked
          : L10n(lang).simulatorSigningNotBlocked,
      _ => L10n(lang).probeReportPartialObservationInconclusive,
    };

/// What was observed, in [lang].
String probeEvidence(ProbeResult r, String lang) {
  if (r.partialStatus != null) {
    final label = probeSimulatorVerdict(r, lang);
    return '$label ${lang == 'ar' ? r.evidenceAr ?? r.evidence : r.evidence}';
  }
  if (lang == 'ar' && r.evidenceAr != null) return r.evidenceAr!;
  if (lang != 'ar' ||
      r.check.id == 'jailbreak' ||
      r.check.id.startsWith('ios-')) {
    return r.evidence;
  }
  if (r.processOnly) {
    return r.status == ProbeStatus.blocked
        ? Ar.androidProcessExit
        : Ar.androidProcessContinued;
  }
  return switch (r.status) {
    ProbeStatus.blocked => Ar.appBlocked,
    ProbeStatus.notBlocked =>
      r.check.id == 'baseline' ? Ar.appAlive : Ar.appOperationContinued,
    ProbeStatus.inconclusive => Ar.appUnknown,
  };
}

/// [resilienceProfile] is whether the active profile includes MAS-R; when it
/// doesn't, a gap is informational rather than a failure.
String renderProbe(ProbeReport r,
    {String lang = 'en', required bool resilienceProfile}) {
  final b = StringBuffer();
  final ios = r.platform != 'android';
  final appName = r.app.split(RegExp(r'[\\/]')).last;
  b.writeln(L10n(lang).probeReportResilienceProbe(appName: appName));
  for (final line in probeApkIdentityLines(r, lang)) {
    b.writeln('  $line');
  }

  if (r.emulatorError != null) {
    b.writeln('  ⏸️  ${L10n(lang).probeReportTheEmulatorOrToolsCouldNotRun}');
    b.writeln('     ${r.emulatorError}');
    b.writeln('');
    b.writeln(
        L10n(lang).probeReportNothingWasProbedCheckThatAegisSetupFinished);
    return b.toString();
  }

  final baseline = r.results.firstWhere((x) => x.check.id == 'baseline',
      orElse: () =>
          ProbeResult(checkById('baseline'), ProbeStatus.inconclusive));
  if (ios && !r.baselineAlive) {
    b.writeln(L10n(lang).probeReportTheIosControlProcessDidNotStayAlive);
    if (r.baselineNote != null) b.writeln(r.baselineNoteOf(lang));
    return b.toString();
  }
  if (!r.baselineAlive) {
    b.writeln('  ⏸️  ${L10n(lang).probeReportBaselineTheAppDidNotStayAliveOn}');
    if (r.baselineNote != null && r.baselineNote!.trim().isNotEmpty) {
      b.writeln(L10n(lang).probeReportLastLogcatLines);
      for (final line in r.baselineNoteOf(lang)!.split('\n')) {
        b.writeln('       $line');
      }
    }
    for (final x in r.scored) {
      b.writeln(
          '  ⏸️  ${probeResultTitle(x, lang)} — ${x.note ?? probeEvidence(x, lang)}');
    }
    b.writeln('');
    b.writeln(L10n(lang).probeReportInconclusiveARaspThatRefusesToRunOn);
    return b.toString();
  }

  b.writeln(
      '  ✅ ${probeCheckTitle(baseline.check, lang)}  ${probeEvidence(baseline, lang)}');
  if (baseline.note != null) b.writeln('       ${probeNote(baseline, lang)}');
  final w = r.scored
      .map((x) => probeResultTitle(x, lang).length)
      .fold(0, (a, b) => a > b ? a : b);
  for (final x in r.scored) {
    final tag = [x.check.masvs, x.check.mastg].whereType<String>().join(' · ');
    b.writeln(
        '  ${probeResultMark(x)} ${probeResultTitle(x, lang).padRight(w)}  ${probeEvidence(x, lang).padRight(26)}  $tag');
    if (probeNote(x, lang) != null) b.writeln('       ${probeNote(x, lang)}');
  }

  if (r.network case final network?) {
    b.writeln('  ${probeMark(networkStatus(network)).trim()} '
        '${L10n(lang).networkCheckTitle}  ${networkEvidence(network, lang)}');
    if (networkNote(network, lang, simulator: r.platform == 'ios-simulator')
        case final note?) {
      b.writeln('       $note');
    }
  }

  b.writeln('');
  final reacted =
      r.scored.where((x) => x.observedStatus == ProbeStatus.blocked).length;
  final gaps =
      r.scored.where((x) => x.observedStatus == ProbeStatus.notBlocked).length;
  final unknown = r.scored
      .where((x) => x.observedStatus == ProbeStatus.inconclusive)
      .length;
  final partial = r.scored.where((x) => x.partialStatus != null).length;
  if (partial > 0) {
    b.writeln(L10n(lang)
        .probeReportPartialSimulatorChecksFullIosConditionsRemain(
            partial: partial));
  }
  b.writeln(L10n(lang).probeReportReactedNoBlockObservedInconclusive(
      reacted: reacted, gaps: gaps, unknown: unknown));
  if (gaps > 0) {
    b.writeln(resilienceProfile
        ? L10n(lang).probeReportTheProbeObservedContinuedExecutionInConditionS(
            gaps: gaps)
        : L10n(lang).probeReportTheProbeObservedContinuedExecutionInConditionS2(
            gaps: gaps));
  }

  b.writeln('');
  b.writeln(L10n(lang).probeReportNotes);
  b.writeln(
      L10n(lang).probeReportAutomaticObservationsCoverProcessBehaviorAppEvents);
  if (!ios) {
    b.writeln(L10n(lang).probeReportThisShowsWhatHappenedOnThisEmulator);
  }
  return b.toString();
}

/// Exit code 2 when an applicable check is incomplete, 1 when a resilience profile
/// has a real gap or the app accepted a swapped certificate, else 0.
int probeExitCode(ProbeReport r, {required bool resilienceProfile}) {
  if (r.emulatorError != null) return 2;
  if (!r.baselineAlive) return 2;
  final network = r.network;
  if (network != null && network.accepted) return 1;
  if (network != null && network.pinnedHosts.isNotEmpty && !network.passed) {
    return 2;
  }
  // `--only network` has no other check to judge.
  if (network != null && r.scored.isEmpty) {
    return network.problem == null ? 0 : 2;
  }
  if (r.scored
          .any((x) => x.applicable && x.status == ProbeStatus.inconclusive) ||
      r.scored.every((x) => !x.applicable)) {
    return 2;
  }
  if (resilienceProfile && r.notBlocked.isNotEmpty) return 1;
  return 0;
}
