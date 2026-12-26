/// The network test of `aegis run`: does the app refuse a certificate that was
/// swapped on its way to the server (AEG-R09)?
///
/// On the rooted Aegis emulator, or an iOS Simulator, the app's HTTPS
/// connections go through a relay on this computer, so the app's own proxy
/// settings don't matter:
///
/// 1. passthrough: nothing is changed; the relay only notes the server names
///    the app reaches and whether it sends them a request.
/// 2. untrusted: every one of them gets a certificate no device trusts.
/// 3. trusted: the hosts in `network_test: pinned_hosts` get a certificate the
///    device does trust, which only pinning refuses.
///
/// Pure orchestration over [NetworkDevice] and [TrafficRelay], so it runs
/// against fakes in tests. No I/O.
library;

import '../l10n/messages.g.dart';
import '../model.dart' show Bilingual;
import 'probe_model.dart';

/// How a certificate names [host], as openssl and keytool take it, or null
/// when it can't. A certificate can't contain a "_": a server with one in its
/// name has a certificate for `*.` and the rest, so the relay does the same.
String? certificateName(String host) {
  if (RegExp(r'^\d{1,3}(\.\d{1,3}){3}$').hasMatch(host)) return 'IP:$host';
  const part = '[a-z0-9][a-z0-9-]*';
  if (RegExp('^$part(\\.$part)*\$').hasMatch(host)) return 'DNS:$host';
  // Apps don't accept a * right before the last part, such as *.com.
  final rest = RegExp('^[a-z0-9_-]+((\\.$part){2,})\$').firstMatch(host)?[1];
  return rest == null ? null : 'DNS:*$rest';
}

/// What the relay saw of one host since [TrafficRelay.begin].
class HostTraffic {
  /// Connections the app opened to it.
  int connections = 0;

  /// The app sent a request: seen as encrypted data of a request's size when
  /// nothing is changed, or as data on the relay's own certificate.
  bool sent = false;

  /// Handshakes the app broke off after it got the relay's certificate.
  int refused = 0;

  /// Handshakes the app completed with the relay's certificate.
  int completed = 0;
}

/// The computer's side of the test: a local TLS relay.
abstract interface class TrafficRelay {
  int get port;

  /// Forgets what was seen, closes open connections, and from now on answers
  /// the hosts in [intercept] with the relay's own certificate. Every other
  /// host is passed through untouched.
  void begin(Set<String> intercept);

  Map<String, HostTraffic> get traffic;

  /// Connections without a server name: they can't be tested.
  int get unnamed;

  /// Makes a throwaway CA, and a certificate for [hosts] signed by it. Each
  /// must have a [certificateName]. Returns null on success.
  Future<String?> createCertificates(List<String> hosts);

  /// The CA in PEM, and the file name Android gives it in its trust store.
  String get caPath;
  String get caName;

  Future<void> close();
}

/// Starting and watching the app.
abstract interface class AppProcess {
  Future<void> forceStop(String package);
  Future<String> launch(String package);
  Future<int?> pidOf(String package);
  Future<int?> waitForProcess(String package, {int timeoutSeconds});
}

/// The emulator's or Simulator's side of the test.
abstract interface class NetworkDevice {
  /// Sends [package]'s HTTPS connections to [port] on this computer.
  Future<String?> startRedirect(String package, int port);

  /// Undoes [startRedirect]; also what an interrupted run left behind.
  Future<String?> stopRedirect();

  /// Adds the CA to the device's trust store until [untrustCa].
  Future<String?> trustCa(String pemPath, String name);
  Future<String?> untrustCa();

  /// Whether process [pid] has the CA in the trust store it reads.
  Future<bool> seesCa(int pid, String name);

  Future<String?> clearAppData(String package);

  /// Runs a Maestro flow. Returns null when every step passed.
  Future<String?> runFlow(String path);
}

class NetworkProbe {
  NetworkProbe(this.device, this.network, this.relay,
      {this.pinnedHosts = const [],
      this.flow,
      this.appClosed =
          const Bilingual(En.networkAppClosed, Ar.networkAppClosed),
      Future<void> Function(Duration)? sleep})
      : _sleep = sleep ?? Future<void>.delayed;

  final AppProcess device;
  final NetworkDevice network;
  final TrafficRelay relay;
  final List<String> pinnedHosts;

  /// Absolute path of a Maestro flow, or null: only open the app.
  final String? flow;
  final Future<void> Function(Duration) _sleep;

  /// What to say when the app does not stay open.
  final Bilingual appClosed;

  /// Seconds to watch the app after it opened (and after the flow).
  static const _minWatch = 10, _maxWatch = 25, _quiet = 5, _maxPhase = 15;

  /// Hosts tested one by one when they were not reached together.
  static const _maxRetries = 5;

  /// The most connections without a server name in one start of the app.
  int _unnamed = 0;

  /// The app must be installed and adb must be root.
  Future<NetworkTestResult> run(String package,
      {void Function(String)? log}) async {
    final emit = log ?? (_) {};
    var contacted = const <String>[];
    NetworkTestResult undecided(String en, String ar,
            {Map<String, HostOutcome> untrusted = const {}}) =>
        NetworkTestResult(
            contacted: contacted,
            pinnedHosts: pinnedHosts,
            untrusted: untrusted,
            unnamed: _unnamed,
            problem: Bilingual(en, ar));
    NetworkTestResult failed(String error,
            {Map<String, HostOutcome> untrusted = const {}}) =>
        undecided(En.networkSetupFailed(error: error),
            Ar.networkSetupFailed(error: error),
            untrusted: untrusted);

    try {
      final stale = await _restore();
      if (stale != null) return failed(stale);
      final redirect = await network.startRedirect(package, relay.port);
      if (redirect != null) return failed(redirect);

      emit('network: listing the servers the app reaches…');
      final normal = await _phase(package, const {});
      if (normal.flowError case final error?) {
        return undecided(En.networkFlowFailed(error: error),
            Ar.networkFlowFailed(error: error));
      }
      final sent = {
        for (final e in relay.traffic.entries)
          if (e.value.sent) e.key
      };
      contacted = relay.traffic.keys.toList()..sort();
      if (!normal.alive) {
        return undecided(appClosed.en, appClosed.ar);
      }
      if (contacted.isEmpty) {
        return relay.unnamed > 0
            ? undecided(En.networkUnnamed, Ar.networkUnnamed)
            : undecided(En.networkNoTraffic, Ar.networkNoTraffic);
      }

      // The others are passed on in every step, and stay without an answer.
      final testable = {
        for (final host in contacted)
          if (certificateName(host) != null) host
      };
      final untrusted = {
        for (final host in contacted) host: HostOutcome.unclear
      };
      final others = contacted.where((h) => !testable.contains(h));
      if (others.isNotEmpty) {
        emit('network: no certificate can name ${others.join(', ')}');
      }
      if (testable.isNotEmpty) {
        final error = await relay.createCertificates(testable.toList());
        if (error != null) return failed(error);

        emit('network: a certificate no device trusts '
            '(${testable.length} hosts)…');
        untrusted.addAll(await _settledOutcomes(package, testable, sent, emit));
      }

      final targets = pinnedHosts.where(testable.contains).toSet();
      if (targets.isEmpty) {
        return NetworkTestResult(
            contacted: contacted,
            pinnedHosts: pinnedHosts,
            untrusted: untrusted,
            unnamed: _unnamed);
      }
      emit('network: a certificate the device trusts '
          '(${targets.join(', ')})…');
      final trust = await network.trustCa(relay.caPath, relay.caName);
      if (trust != null) return failed(trust, untrusted: untrusted);
      final trusted = await _settledOutcomes(package, targets, sent, emit,
          needsCa: relay.caName);
      return NetworkTestResult(
          contacted: contacted,
          pinnedHosts: pinnedHosts,
          untrusted: untrusted,
          trusted: trusted,
          unnamed: _unnamed);
    } catch (e) {
      return failed('$e');
    } finally {
      final error = await _restore();
      if (error != null) emit('network: could not restore: $error');
    }
  }

  Future<String?> _restore() async {
    // Both always run: one that fails must not leave the other in place.
    String? first;
    for (final undo in [network.stopRedirect, network.untrustCa]) {
      String? error;
      try {
        error = await undo();
      } catch (e) {
        error = '$e';
      }
      first ??= error;
    }
    return first;
  }

  /// Opens the app from a clean state while [intercept] get the relay's
  /// certificate.
  Future<({bool alive, int? pid, String? flowError})> _phase(
      String package, Set<String> intercept) async {
    await device.forceStop(package);
    final cleared = await network.clearAppData(package);
    if (cleared != null) throw StateError(cleared);
    relay.begin(intercept);
    await device.launch(package);
    var pid = await device.waitForProcess(package, timeoutSeconds: 40);
    String? flowError;
    if (flow case final path?) {
      flowError = await network.runFlow(path);
      // A flow may start the app again.
      pid = await device.pidOf(package);
    }
    final seconds = intercept.isEmpty ? _maxWatch : _maxPhase;
    var seen = 0, lastNew = 0;
    for (var second = 1; second <= seconds; second++) {
      await _sleep(const Duration(seconds: 1));
      final traffic = relay.traffic;
      final connections =
          traffic.values.fold(0, (sum, host) => sum + host.connections);
      if (connections != seen) {
        seen = connections;
        lastNew = second;
      }
      // Another client of the app can call the same host later, and treat the
      // certificate differently: one refusal does not end the watch.
      final answered = intercept.every(
          (h) => traffic[h]?.sent == true || (traffic[h]?.refused ?? 0) > 0);
      if (second >= _minWatch &&
          seen > 0 &&
          answered &&
          second - lastNew >= _quiet) {
        break;
      }
    }
    if (relay.unnamed > _unnamed) _unnamed = relay.unnamed;
    final alive = pid != null && await device.pidOf(package) == pid;
    return (alive: alive, pid: pid, flowError: flowError);
  }

  /// [_outcomes], and again for the hosts the app did not get to. Refusing one
  /// host can stop the app before it reaches the next, such as a login before
  /// the API, and the next one can still accept anything.
  Future<Map<String, HostOutcome>> _settledOutcomes(String package,
      Set<String> hosts, Set<String> sent, void Function(String) emit,
      {String? needsCa}) async {
    final outcomes = await _outcomes(package, hosts, sent, needsCa: needsCa);
    Set<String> missed() => {
          for (final e in outcomes.entries)
            if (e.value == HostOutcome.unclear) e.key
        };
    Future<void> again(Set<String> some) async {
      emit('network: again, only ${some.join(', ')}…');
      outcomes.addAll(await _outcomes(package, some, sent, needsCa: needsCa));
    }

    // Without the hosts that answered, the app often reaches all the others.
    final first = missed();
    if (first.length > 1 && first.length < hosts.length) await again(first);
    if (hosts.length > 1) {
      for (final host in missed().take(_maxRetries)) {
        await again({host});
      }
    }
    return outcomes;
  }

  /// What the app did with the relay's certificate, for each of [hosts].
  Future<Map<String, HostOutcome>> _outcomes(
      String package, Set<String> hosts, Set<String> sent,
      {String? needsCa}) async {
    final phase = await _phase(package, hosts);
    // A refusal only counts when the app was running, and, for pinning, when
    // it could have accepted: it reads a trust store that has the CA.
    final pid = phase.pid;
    final counts = phase.alive &&
        (needsCa == null || pid != null && await network.seesCa(pid, needsCa));
    final traffic = relay.traffic;
    return {
      for (final host in hosts)
        host: switch (traffic[host]) {
          HostTraffic(sent: true) => HostOutcome.accepted,
          HostTraffic(refused: > 0) when counts => HostOutcome.refused,
          // The certificate is checked after the handshake (OkHttp's pinner,
          // http_certificate_pinning): the request the app normally sends
          // never comes. Without such a request, silence means nothing.
          HostTraffic(completed: > 0) when counts && sent.contains(host) =>
            HostOutcome.refused,
          _ => HostOutcome.unclear,
        }
    };
  }
}
