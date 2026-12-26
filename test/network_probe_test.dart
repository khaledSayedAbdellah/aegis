import 'dart:convert';
import 'dart:io';

import 'package:aegis/src/config.dart';
import 'package:aegis/src/engine.dart';
import 'package:aegis/src/l10n/messages.g.dart';
import 'package:aegis/src/model.dart';
import 'package:aegis/src/probe/device.dart';
import 'package:aegis/src/probe/network_probe.dart';
import 'package:aegis/src/probe/probe_model.dart';
import 'package:aegis/src/probe/probe_report.dart';
import 'package:aegis/src/probe/probe_runner.dart';
import 'package:aegis/src/reporters/json.dart';
import 'package:aegis/src/reporters/probe_view.dart';
import 'package:aegis/src/rules/runtime_security_rules.dart';
import 'package:aegis/src/security/runtime_security.dart';
import 'package:test/test.dart';

import 'probe_runner_test.dart' show FakeDevice;
import 'support/fake_host.dart';

enum App { plain, acceptsAll, pinned, pinnedAfterHandshake, idle }

/// The emulator and the relay together: [hosts] says how the app treats the
/// certificate of each host it calls.
class FakeNetwork extends FakeDevice implements NetworkDevice, TrafficRelay {
  FakeNetwork(this.hosts);
  final Map<String, App> hosts;

  /// Hosts called only when this one answered, such as an API after a login.
  final after = <String, String>{};

  /// Hosts called only while nothing is intercepted.
  final onlyFirst = <String>{};
  bool closesWhenIntercepted = false;
  bool caVisible = true;
  String? redirectError, trustError, flowError, restoreError;

  /// Fails only after the test, when there is something to undo.
  String? undoError;
  final flows = <String>[];
  List<String>? certificateFor;
  bool redirected = false, trusted = false;
  int? currentPid = 1234;

  @override
  Map<String, HostTraffic> traffic = {};
  @override
  int unnamed = 0;
  Set<String> intercept = const {};

  /// The hosts that got the relay's certificate, for each start of the app.
  Iterable<String> get steps => calls.where((c) => c.startsWith('begin'));

  bool _works(String host) {
    if (!intercept.contains(host)) return true;
    return switch (hosts[host]!) {
      App.acceptsAll => true,
      App.plain => trusted,
      _ => false,
    };
  }

  @override
  Future<String> launch(String package) async {
    currentPid = closesWhenIntercepted && intercept.isNotEmpty ? null : 1234;
    for (final MapEntry(key: host, value: app) in hosts.entries) {
      final first = after[host];
      if (first != null && !_works(first)) continue;
      if (onlyFirst.contains(host) && intercept.isNotEmpty) continue;
      final seen = traffic[host] = HostTraffic()..connections = 1;
      if (!intercept.contains(host)) {
        seen.sent = app != App.idle;
      } else if (app == App.idle) {
        seen.completed = trusted ? 1 : 0;
        seen.refused = trusted ? 0 : 1;
      } else if (_works(host)) {
        seen
          ..completed = 1
          ..sent = true;
      } else if (app == App.pinnedAfterHandshake && trusted) {
        seen.completed = 1;
      } else {
        seen.refused = 1;
      }
    }
    return super.launch(package);
  }

  @override
  Future<int?> pidOf(String package) async => currentPid;

  @override
  void begin(Set<String> intercept) {
    this.intercept = intercept;
    traffic = {};
    calls.add('begin ${intercept.join(',')}');
  }

  @override
  int get port => 5000;
  @override
  String get caPath => '/work/ca.pem';
  @override
  String get caName => '0a1b2c3d.0';
  @override
  Future<String?> createCertificates(List<String> hosts) async {
    certificateFor = hosts;
    return null;
  }

  @override
  Future<void> close() async {}

  @override
  Future<String?> startRedirect(String package, int port) async {
    redirected = true;
    return redirectError;
  }

  @override
  Future<String?> stopRedirect() async {
    final undoes = redirected;
    redirected = false;
    return restoreError ?? (undoes ? undoError : null);
  }

  @override
  Future<String?> trustCa(String pemPath, String name) async {
    trusted = true;
    return trustError;
  }

  @override
  Future<String?> untrustCa() async {
    trusted = false;
    return null;
  }

  @override
  Future<bool> seesCa(int pid, String name) async => caVisible;
  @override
  Future<String?> clearAppData(String package) async {
    calls.add('clear');
    return null;
  }

  @override
  Future<String?> runFlow(String path) async {
    flows.add(path);
    return flowError;
  }
}

Future<NetworkTestResult> probe(FakeNetwork n,
        {List<String> pinned = const [], String? flow}) =>
    NetworkProbe(n, n, n, pinnedHosts: pinned, flow: flow, sleep: (_) async {})
        .run('com.x');

const accepted = HostOutcome.accepted,
    refused = HostOutcome.refused,
    unclear = HostOutcome.unclear;

void main() {
  group('the network test', () {
    test('tells each way of handling a certificate apart', () async {
      final n = FakeNetwork({
        'plain.test': App.plain,
        'all.test': App.acceptsAll,
        'pin.test': App.pinned,
        'late.test': App.pinnedAfterHandshake,
      });
      final r = await probe(n, pinned: ['plain.test', 'pin.test', 'late.test']);
      expect(r.contacted, ['all.test', 'late.test', 'pin.test', 'plain.test']);
      expect(n.certificateFor, r.contacted);
      expect(r.untrusted, {
        'all.test': accepted,
        'late.test': refused,
        'pin.test': refused,
        'plain.test': refused,
      });
      expect(r.trusted,
          {'plain.test': accepted, 'pin.test': refused, 'late.test': refused});
      expect(r.acceptedUntrusted, ['all.test']);
      expect(r.acceptedTrusted, ['plain.test']);
      expect(r.passed, isFalse);
      expect((n.redirected, n.trusted), (false, false));
      // Every phase starts from the same state.
      expect(n.calls.where((c) => c == 'clear'), hasLength(3));
    });

    test('passes only when every pinned host refused', () async {
      final hosts = {'a.test': App.pinned, 'b.test': App.pinned};
      expect(
          (await probe(FakeNetwork(hosts), pinned: ['a.test', 'b.test']))
              .passed,
          isTrue);
      final missing =
          await probe(FakeNetwork(hosts), pinned: ['a.test', 'c.test']);
      expect(missing.passed, isFalse);
      expect(missing.undecidedPins, ['c.test']);
      expect((await probe(FakeNetwork(hosts))).passed, isFalse,
          reason: 'pinning was not tested');
    });

    test('without pinned hosts nothing is added to the trust store', () async {
      final n = FakeNetwork({'a.test': App.plain})..trustError = 'called';
      final r = await probe(n);
      expect(r.problem, isNull);
      expect(r.untrusted, {'a.test': refused});
      expect(r.trusted, isEmpty);
    });

    test('a host behind another pinned one is tried on its own', () async {
      final n = FakeNetwork({'login.test': App.pinned, 'api.test': App.plain})
        ..after['api.test'] = 'login.test';
      final r = await probe(n, pinned: ['login.test', 'api.test']);
      expect(r.trusted, {'login.test': refused, 'api.test': accepted});
      expect(n.steps, [
        'begin ',
        'begin api.test,login.test',
        'begin api.test',
        'begin login.test,api.test',
        'begin api.test',
      ]);
    });

    group('a host behind one that refused', () {
      FakeNetwork app() => FakeNetwork({
            'api.test': App.acceptsAll,
            'cdn.test': App.plain,
            'config.test': App.pinned,
          })
            ..after['api.test'] = 'config.test'
            ..after['cdn.test'] = 'config.test';

      test('is tried again without it, so one that accepts anything is found',
          () async {
        for (final pinned in [
          <String>[],
          ['config.test']
        ]) {
          final n = app();
          final r = await probe(n, pinned: pinned);
          expect(r.untrusted, {
            'api.test': accepted,
            'cdn.test': refused,
            'config.test': refused,
          });
          expect(r.acceptedUntrusted, ['api.test']);
          expect(r.passed, isFalse);
          // Both together: one more start of the app, not one for each.
          expect(n.steps.take(3), [
            'begin ',
            'begin api.test,cdn.test,config.test',
            'begin api.test,cdn.test',
          ]);
        }
      });

      test('is tried on its own when they hold each other back', () async {
        final n = app()..after['api.test'] = 'cdn.test';
        final r = await probe(n);
        expect(r.acceptedUntrusted, ['api.test']);
        expect(n.steps.last, 'begin api.test');
      });
    });

    test('a host that never gave an answer is not a pass', () async {
      final n = FakeNetwork({'a.test': App.pinned, 'b.test': App.plain});
      // Called at the first start only.
      n.onlyFirst.add('b.test');
      final r = await probe(n, pinned: ['a.test']);
      expect(r.untrusted, {'a.test': refused, 'b.test': unclear});
      expect(r.trusted, {'a.test': refused});
      expect(r.undecidedHosts, ['b.test']);
      expect(r.passed, isFalse);
    });

    test('a pinned host that refused the trusted one needs no other answer',
        () {
      const r = NetworkTestResult(
          contacted: ['a.test'],
          pinnedHosts: ['a.test'],
          untrusted: {'a.test': unclear},
          trusted: {'a.test': refused});
      expect(r.undecidedHosts, isEmpty);
      expect(r.passed, isTrue);
    });

    test('a connection without a server name is not a pass', () async {
      final n = FakeNetwork({'a.test': App.pinned})..unnamed = 2;
      final r = await probe(n, pinned: ['a.test']);
      expect(r.trusted, {'a.test': refused});
      expect(r.unnamed, 2);
      expect(r.passed, isFalse);
      // Alone, it is the reason nothing was tested.
      final alone = await probe(FakeNetwork({})..unnamed = 1);
      expect(alone.problem!.en, En.networkUnnamed);
      expect(alone.unnamed, 1);
    });

    test('a host no certificate can name is left alone, and has no answer',
        () async {
      final n = FakeNetwork({
        'a.test': App.pinned,
        'my_bucket.s3.test': App.acceptsAll,
        'a.b_c.test': App.acceptsAll,
      });
      final r = await probe(n, pinned: ['a.test', 'a.b_c.test']);
      expect(n.certificateFor, ['a.test', 'my_bucket.s3.test']);
      expect(n.steps, everyElement(isNot(contains('a.b_c.test'))));
      expect(r.contacted, contains('a.b_c.test'));
      expect(r.untrusted, {
        'a.test': refused,
        'my_bucket.s3.test': accepted,
        'a.b_c.test': unclear,
      });
      expect(r.undecidedPins, ['a.b_c.test']);

      final only = FakeNetwork({'a.b_c.test': App.acceptsAll});
      final none = await probe(only);
      expect(only.certificateFor, isNull);
      expect(none.undecidedHosts, ['a.b_c.test']);
      expect(none.problem, isNull);
    });

    group('silence is not a refusal', () {
      test('when the app closed', () async {
        final n = FakeNetwork({'a.test': App.pinned})
          ..closesWhenIntercepted = true;
        final r = await probe(n, pinned: ['a.test']);
        expect(r.untrusted, {'a.test': unclear});
        expect(r.trusted, {'a.test': unclear});
      });
      test('when the app could not see the CA', () async {
        final n = FakeNetwork({'a.test': App.plain})..caVisible = false;
        n.hosts['a.test'] = App.pinned;
        final r = await probe(n, pinned: ['a.test']);
        expect(r.trusted, {'a.test': unclear});
      });
      test('when the app never sends that host a request', () async {
        final r =
            await probe(FakeNetwork({'a.test': App.idle}), pinned: ['a.test']);
        expect(r.trusted, {'a.test': unclear});
      });
    });

    test('a second client of the app that accepts later is not missed',
        () async {
      for (final second in [1, 4, 9]) {
        final n = FakeNetwork({'a.test': App.pinned});
        var phase = n.traffic, seconds = 0;
        final r = await NetworkProbe(n, n, n, pinnedHosts: ['a.test'],
            sleep: (_) async {
          if (!identical(phase, n.traffic)) {
            phase = n.traffic;
            seconds = 0;
          }
          if (++seconds == second && n.intercept.isNotEmpty) {
            n.traffic['a.test']!
              ..connections = 2
              ..completed = 1
              ..sent = true;
          }
        }).run('com.x');
        expect(r.untrusted, {'a.test': accepted}, reason: '$second s');
        expect(r.trusted, {'a.test': accepted}, reason: '$second s');
      }
    });

    test('a redirect that stays does not keep the CA in place', () async {
      final n = FakeNetwork({'a.test': App.pinned})..undoError = 'left';
      final r = await probe(n, pinned: ['a.test']);
      expect(r.trusted, {'a.test': refused});
      expect(n.trusted, isFalse);
    });

    test('says why it stopped, and puts the emulator back', () async {
      Future<String> problem(FakeNetwork n, {String? flow}) async {
        final r = await probe(n, pinned: ['a.test'], flow: flow);
        expect(r.passed, isFalse);
        expect((n.redirected, n.trusted), (false, false));
        return r.problem!.en;
      }

      FakeNetwork app() => FakeNetwork({'a.test': App.pinned});
      expect(await problem(FakeNetwork({})), En.networkNoTraffic);
      expect(
          await problem(FakeNetwork({})
            ..defaultAlive = false
            ..currentPid = null),
          isNotEmpty);
      expect(await problem(app()..redirectError = 'no iptables'),
          contains('no iptables'));
      expect(
          await problem(app()..trustError = 'no mount'), contains('no mount'));
      expect(await problem(app()..restoreError = 'left'), contains('left'));
      expect(await problem(app()..flowError = 'exit 1', flow: '/f.yaml'),
          contains('exit 1'));
    });

    test('the flow runs in every phase; it may fail once hosts are refused',
        () async {
      final n = FakeNetwork({'a.test': App.pinned});
      final r = await probe(n, pinned: ['a.test'], flow: '/p/login.yaml');
      expect(n.flows, List.filled(3, '/p/login.yaml'));
      expect(r.passed, isTrue);
    });
  });

  group('the probe', () {
    Future<ProbeReport> run(FakeDevice rooted, List<String> log,
            {Set<String>? only}) =>
        ProbeRunner(FakeDevice(), rootDevice: rooted,
                networkTest: (device, package) async {
          log.add('$package ${identical(device, rooted)}');
          return const NetworkTestResult(contacted: ['a.test']);
        }, pinnedHosts: ['a.test'], wait: Duration.zero, sleep: (_) async {})
            .run(
                appPath: 'app.apk',
                package: 'com.x',
                workDir: '/tmp',
                only: only);

    test('runs it on the rooted emulator, then drops root', () async {
      final rooted = FakeDevice(), log = <String>[];
      final r = await run(rooted, log, only: {'network'});
      expect(log, ['com.x true']);
      expect(r.network!.contacted, ['a.test']);
      expect(r.scored, isEmpty);
      expect(rooted.calls, ['boot', 'install', 'root', 'unroot']);
    });

    test('leaves it out when other checks are chosen', () async {
      final log = <String>[];
      final r = await run(FakeDevice(), log, only: {'root'});
      expect((r.network, log.length), (null, 0));
    });

    test('a failed install is a reason, not a crash', () async {
      final r = await run(FakeDevice()..installError = 'no space', [],
          only: {'network'});
      expect(r.network!.problem!.en, contains('no space'));
      expect(r.network!.undecidedPins, ['a.test']);
      expect(probeExitCode(r, resilienceProfile: false), 2);
    });
  });

  group('AEG-R09', () {
    Future<AuditReport> audit(ProbeOutcome probe,
        {String yaml = '', RuntimeSecurityResult? scenario}) async {
      final dir = Directory.systemTemp.createTempSync('aegis-network-');
      addTearDown(() => dir.deleteSync(recursive: true));
      File('${dir.path}/pubspec.yaml').writeAsStringSync('name: app\n');
      return runAudit(dir.path,
          rules: runtimeSecurityRules,
          config: AegisConfig.parse(yaml),
          apkPath: File('test/fixtures/apk/secure.apk').absolute.path,
          probe: probe,
          runtimeSecurity: scenario ??
              const RuntimeSecurityResult({},
                  requested: false, configured: false),
          offline: true);
    }

    ProbeOutcome ran(NetworkTestResult? n) => ProbeOutcome.ran(ProbeReport(
        app: '/x/app.apk', baselineAlive: true, results: const [], network: n));
    RuleResult r09(AuditReport r) =>
        r.results.firstWhere((x) => x.meta.id == 'AEG-R09');
    const asked = 'network_test: {pinned_hosts: [a.test]}\n';

    test('fails on an accepted certificate, passes when pins refused',
        () async {
      final bad = r09(await audit(ran(const NetworkTestResult(
          contacted: ['a.test', 'b.test'],
          pinnedHosts: ['a.test'],
          untrusted: {'a.test': refused, 'b.test': accepted},
          trusted: {'a.test': accepted}))));
      expect(bad.status, RuleStatus.failed);
      expect(bad.findings.map((f) => f.message), [
        En.networkAcceptedUntrusted(host: 'b.test'),
        En.networkAcceptedTrusted(host: 'a.test'),
      ]);
      expect(bad.findings.first.file, 'app.apk!/runtime');
      final good = r09(await audit(
          ran(const NetworkTestResult(
              contacted: ['a.test'],
              pinnedHosts: ['a.test'],
              untrusted: {'a.test': refused},
              trusted: {'a.test': refused})),
          yaml: asked));
      expect(good.status, RuleStatus.passed);
    });

    test('without network_test, no answer is a note, not unfinished work',
        () async {
      final open = await audit(ran(const NetworkTestResult(
          contacted: ['a.test'], untrusted: {'a.test': refused})));
      expect(r09(open).status, RuleStatus.evidenceOnly);
      expect(r09(open).note, contains('The app reached: a.test'));
      expect(open.incomplete, isEmpty);
      final closed = await audit(ran(const NetworkTestResult(
          problem: Bilingual(En.networkAppClosed, Ar.networkAppClosed))));
      expect(r09(closed).status, RuleStatus.evidenceOnly);
      expect(r09(closed).noteAr, Ar.networkAppClosed);
      for (final none in [ran(null), const ProbeOutcome.skipped('no adb')]) {
        expect(r09(await audit(none)).status, RuleStatus.notApplicable);
      }
    });

    test('with network_test, no answer is incomplete and says why', () async {
      for (final (outcome, reason) in [
        (
          ran(const NetworkTestResult(
              contacted: ['b.test'], pinnedHosts: ['a.test'])),
          'a.test'
        ),
        (
          ran(const NetworkTestResult(
              pinnedHosts: ['a.test'],
              problem: Bilingual(En.networkAppClosed, Ar.networkAppClosed))),
          En.networkAppClosed
        ),
        (const ProbeOutcome.skipped('no adb'), 'no adb'),
      ]) {
        final r = r09(await audit(outcome, yaml: asked));
        expect(r.status, RuleStatus.incomplete);
        expect(r.note, contains(reason));
      }
      // --no-probe is a choice.
      final off = await audit(
          const ProbeOutcome.skipped('off', requested: false),
          yaml: asked);
      expect(r09(off).status, RuleStatus.notApplicable);
    });

    test('names the hosts without an answer, and does not pass', () async {
      const n = NetworkTestResult(
          contacted: ['a.test', 'b.test'],
          pinnedHosts: ['a.test'],
          untrusted: {'a.test': refused, 'b.test': unclear},
          trusted: {'a.test': refused});
      final open = r09(await audit(ran(n), yaml: asked));
      expect(open.status, RuleStatus.incomplete);
      expect(open.note, contains(En.networkHostsUndecided(hosts: 'b.test')));
      expect(open.noteAr, contains(Ar.networkHostsUndecided(hosts: 'b.test')));
      expect(networkStatus(n), ProbeStatus.inconclusive);
      expect(probeExitCode(ran(n).report!, resilienceProfile: false), 2);

      // Nobody asked for the test: a note, not an unfinished audit.
      final bonus = r09(await audit(ran(const NetworkTestResult(
          contacted: ['a.test', 'b.test'],
          untrusted: {'a.test': refused, 'b.test': unclear}))));
      expect(bonus.status, RuleStatus.evidenceOnly);
      expect(bonus.note, contains(En.networkHostsUndecided(hosts: 'b.test')));
    });

    test('names connections without a server name, and does not pass',
        () async {
      const n = NetworkTestResult(
          contacted: ['a.test'],
          pinnedHosts: ['a.test'],
          untrusted: {'a.test': refused},
          trusted: {'a.test': refused},
          unnamed: 2);
      final report = await audit(ran(n), yaml: asked);
      expect(r09(report).status, RuleStatus.incomplete);
      expect(r09(report).note, contains(En.networkSomeUnnamed));
      expect(r09(report).noteAr, contains(Ar.networkSomeUnnamed));
      expect(networkStatus(n), ProbeStatus.inconclusive);
      expect(probeExitCode(ran(n).report!, resilienceProfile: false), 2);
      final json = jsonDecode(renderJson(report)) as Map;
      expect(
          ((json['probe'] as Map)['network'] as Map)['unnamedConnections'], 2);

      // Nobody asked for the test: a note, not an unfinished audit.
      final bonus = r09(await audit(ran(const NetworkTestResult(
          contacted: ['a.test'], untrusted: {'a.test': refused}, unnamed: 1))));
      expect(bonus.status, RuleStatus.evidenceOnly);
      expect(bonus.note, contains(En.networkSomeUnnamed));
    });

    test('on the Simulator says that it is not the build that ships', () async {
      ProbeOutcome simulator(NetworkTestResult? n) =>
          ProbeOutcome.ran(ProbeReport(
              app: '/x/Runner.app',
              baselineAlive: n != null,
              platform: 'ios-simulator',
              results: const [],
              network: n));
      final bad = r09(await audit(simulator(const NetworkTestResult(
          contacted: ['a.test'],
          pinnedHosts: ['a.test'],
          untrusted: {'a.test': refused},
          trusted: {'a.test': accepted}))));
      expect(bad.findings.single.message,
          '${En.networkAcceptedTrusted(host: 'a.test')} ${En.networkSimulatorBuild}');
      final open = r09(await audit(simulator(const NetworkTestResult(
          contacted: ['a.test'], untrusted: {'a.test': refused}))));
      expect(open.noteAr, endsWith(Ar.networkSimulatorBuild));
      final closed = r09(await audit(simulator(null), yaml: asked));
      expect(closed.status, RuleStatus.incomplete);
      expect(closed.note, En.networkAppClosedIos);
    });

    test('adds to the scenario of --runtime-scenario', () async {
      final r = r09(await audit(
          ran(const NetworkTestResult(
              contacted: ['b.test'], untrusted: {'b.test': accepted})),
          scenario: const RuntimeSecurityResult({
            'baseline': true,
            'cleanup': true,
            'errors': [],
            'baseline_hosts': ['a.test'],
            'phases': ['untrusted'],
            'network': [
              {'phase': 'untrusted', 'host': 'a.test'}
            ],
          }, hosts: [
            'a.test'
          ])));
      expect(r.status, RuleStatus.failed);
      expect(r.findings, hasLength(2));
    });

    test('is in the reports, and in the exit code of aegis probe', () async {
      const n = NetworkTestResult(
          contacted: ['a.test'],
          pinnedHosts: ['a.test'],
          untrusted: {'a.test': refused},
          trusted: {'a.test': accepted});
      final report = await audit(ran(n));
      final line = ProbeView.of(report, 'ar')!.lines.single;
      expect(line.ruleId, 'AEG-R09');
      expect(line.status, ProbeStatus.notBlocked);
      expect(
          line.evidence, contains(Ar.networkAcceptedTrusted(host: 'a.test')));
      final json = jsonDecode(renderJson(report)) as Map;
      expect((json['probe'] as Map)['network'], {
        'rule': 'AEG-R09',
        'hosts': ['a.test'],
        'pinnedHosts': ['a.test'],
        'untrustedCertificate': {'a.test': 'refused'},
        'trustedCertificate': {'a.test': 'accepted'},
      });

      int code(NetworkTestResult n) =>
          probeExitCode(ran(n).report!, resilienceProfile: false);
      expect(code(n), 1);
      expect(code(const NetworkTestResult(pinnedHosts: ['a.test'])), 2);
      expect(code(const NetworkTestResult(contacted: ['a.test'])), 0);
      // `--only network` that tested nothing is not a success.
      expect(
          code(const NetworkTestResult(
              problem: Bilingual(En.networkNoTraffic, Ar.networkNoTraffic))),
          2);
    });
  });

  group('network_test in aegis.yaml', () {
    test('is read, and survives a command-line profile', () {
      final c = AegisConfig.parse('network_test:\n'
              '  pinned_hosts: [API.example.com, api.example.com]\n'
              '  flow: test/login.yaml\n')
          .copyWith(lang: 'ar');
      expect(c.networkTest.pinnedHosts, ['api.example.com']);
      expect(c.networkTest.flow, 'test/login.yaml');
      expect(c.networkTest.isSet, isTrue);
    });
    test('is not set by what aegis init writes', () {
      final c = AegisConfig.parse(
          'network_test:\n  pinned_hosts: []\n  flow: <path-to-file>\n');
      expect(c.networkTest.isSet, isFalse);
    });
    test('mistakes are errors', () {
      for (final bad in [
        'network_test: [api.example.com]',
        'network_test: {pinned_host: [api.example.com]}',
        'network_test: {pinned_hosts: ["https://api.example.com"]}',
        'network_test: {pinned_hosts: ["api.example.com:8443"]}',
        'network_test: {pinned_hosts: ["*.example.com"]}',
        'network_test: {flow: [a.yaml]}',
      ]) {
        expect(
            () => AegisConfig.parse(bad),
            throwsA(isA<FormatException>().having(
                (e) => e.message, 'message', contains('network_test: '))),
            reason: bad);
      }
    });
  });

  group('the emulator', () {
    const adb = '/sdk/adb';
    late FakeHost host;
    late Device device;
    void answer(List<String> args, {String out = '', int code = 0}) => host
        .answer(adb, ['-s', 'emulator-5554', ...args], stdout: out, code: code);

    setUp(() async {
      host = FakeHost()..installed.add(adb);
      device = Device(host,
          ProbeTools(adb: adb, emulator: '/sdk/e', avdName: 'aegis-probe'));
      host.answer(adb, ['devices'], stdout: 'emulator-5554\tdevice\n');
      answer(['emu', 'avd', 'name'], out: 'aegis-probe\nOK\n');
      answer(['shell', 'getprop', 'sys.boot_completed'], out: '1');
      expect(await device.bootEmulator(), isNull);
      host.log.clear();
    });

    test('redirects only the uid of this package', () async {
      answer(['shell', 'pm', 'list', 'packages', '-U', 'com.x'],
          out: 'package:com.x.other uid:10200\npackage:com.x uid:10123\n');
      answer(['reverse', 'tcp:0', 'tcp:5000'], out: '40001\n');
      expect(await device.startRedirect('com.x', 5000), isNull);
      final rules = host.log.last;
      expect(rules, contains('--uid-owner 10123 -j REDIRECT'));
      expect(rules, contains('--to-ports 40001'));
      expect(rules, isNot(contains('10200')));
    });

    test('says when the package or the redirect is not there', () async {
      answer(['shell', 'pm', 'list', 'packages', '-U', 'com.x'],
          out: 'package:com.x.other uid:10200\n');
      expect(await device.startRedirect('com.x', 5000), contains('uid'));
      // Nothing answered "clean".
      expect(await device.stopRedirect(), contains('could not remove'));
    });

    test('a flow without Maestro says so', () async {
      expect(await device.runFlow('/f.yaml'), contains('Maestro'));
    });
  });
}
