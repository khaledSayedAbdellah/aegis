/// Checks the network test (AEG-R09) on a real app and emulator: network_app
/// calls each host with a different kind of TLS setup, and aegis must say the
/// right thing about every one.
///
///     dart run benchmark/network.dart
///
/// 1. Updates network_app/assets/pins.json (network_pins.dart) and builds the
///    app, so the pins fit the certificates the hosts have today.
/// 2. Opens the app with nothing changed: every call must work. A wrong pin
///    also refuses a swapped certificate, and would look like a right one.
/// 3. Runs the probe and compares.
///
/// Needs Flutter and `aegis setup --android`. Exits with code 1 when a result
/// differs, and 2 when it could not run.
library;

import 'dart:ffi' show Abi;
import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:aegis/src/probe/device.dart';
import 'package:aegis/src/probe/host.dart';
import 'package:aegis/src/probe/toolchain.dart';
import 'package:aegis/src/services/android_probe.dart';
import 'package:path/path.dart' as p;

import 'network_pins.dart' show updatePins;

const accepted = HostOutcome.accepted, refused = HostOutcome.refused;

/// What the app does with a certificate no device trusts, and with one the
/// emulator trusts, which only pinning refuses.
const cases = <String, (String, HostOutcome untrusted, HostOutcome trusted)>{
  'example.com': ('Dart, no pinning', refused, accepted),
  'www.example.com': ('Dart, accepts any certificate', accepted, accepted),
  'example.net': ('Dart, compares in the callback', refused, accepted),
  'www.example.net': ('Dart, SecurityContext', refused, refused),
  'example.org': ('Dart, pinned in Android config', refused, accepted),
  'www.example.org': ('Kotlin, pinned in Android config', refused, refused),
  'example.edu': ('OkHttp, no pinning', refused, accepted),
  'www.example.edu': ('OkHttp, CertificatePinner', refused, refused),
  'www.iana.org': ('http_certificate_pinning', refused, refused),
};

/// Pinned in the settings, but the app never calls it.
const notCalled = 'not-called.example.com';

const _package = 'dev.aegis.benchmark.network_app';
final _app = p.join(p.dirname(p.fromUri(Platform.script)), 'network_app');

Future<void> main() async {
  final host = SystemHost();
  final tools = await ProbeTools.resolve(host, Toolchain(host));
  final missing = tools.missing(only: {'network'});
  if (missing.isNotEmpty) {
    _stop('Missing: ${missing.join(', ')}. Run: aegis setup --android');
  }

  try {
    final changed = await updatePins(File(p.join(_app, 'assets', 'pins.json')));
    _log(changed.isEmpty
        ? 'pins: up to date'
        : 'pins: updated for ${changed.join(', ')}');
  } on IOException catch (e) {
    _stop('Could not read a certificate: $e');
  }

  _log('building the app…');
  final arm = '${Abi.current()}'.endsWith('arm64');
  final build = await Process.run(
      'flutter',
      [
        'build', 'apk', '--release', //
        '--target-platform', arm ? 'android-arm64' : 'android-x64',
      ],
      workingDirectory: _app,
      runInShell: Platform.isWindows);
  if (build.exitCode != 0) _stop('${build.stdout}\n${build.stderr}');
  final apk =
      p.join(_app, 'build', 'app', 'outputs', 'flutter-apk', 'app-release.apk');

  // Started here, so the probe finds it running and leaves it to this script.
  final device = Device(host, tools);
  final logs = Directory.systemTemp.createTempSync('aegis_benchmark_');
  var code = 2;
  try {
    final problem = await device.bootEmulator(
            log: _log, logPath: p.join(logs.path, 'emulator.log')) ??
        await _worksUnchanged(device, apk);
    if (problem != null) {
      stderr.writeln(problem);
    } else {
      code = await _probe(apk);
    }
  } finally {
    await device.shutdownIfStarted();
    logs.deleteSync(recursive: true);
  }
  exit(code);
}

/// Null when every call of the app succeeds.
Future<String?> _worksUnchanged(Device device, String apk) async {
  _log('opening the app with nothing changed…');
  await device.uninstall(_package);
  final install = await device.install(apk);
  if (install != null) return install;
  try {
    await device.clearLogcat();
    await device.launch(_package);
    final results = <String, String>{};
    for (var i = 0; i < 30 && results.length < cases.length; i++) {
      await Future<void>.delayed(const Duration(seconds: 1));
      for (final m in RegExp(r'NETBENCH (\S+) (OK|FAIL.*)')
          .allMatches(await device.logcat())) {
        results[m[1]!] = m[2]!;
      }
    }
    final broken = [
      for (final host in {...cases.keys, ...results.keys})
        if (results[host] != 'OK' || !cases.containsKey(host))
          '  $host: ${results[host] ?? 'no answer'}'
    ];
    return broken.isEmpty
        ? null
        : 'The app does not work before any certificate is swapped:\n'
            '${broken.join('\n')}';
  } finally {
    await device.uninstall(_package);
  }
}

Future<int> _probe(String apk) async {
  final outcome = await runAndroidProbe(apk,
      log: _log,
      config: AegisConfig(
          networkTest:
              NetworkTestConfig(pinnedHosts: [...cases.keys, notCalled])),
      projectRoot: _app,
      only: {'network'});
  final result = outcome.report?.network;
  if (result == null || result.problem != null) {
    stderr.writeln('The network test did not finish: '
        '${outcome.skipped ?? result?.problem?.en ?? 'no result'}');
    return 2;
  }

  var wrong = 0;
  void row(String host, String what, String phase, HostOutcome expected,
      HostOutcome? actual) {
    final ok = (actual ?? HostOutcome.unclear) == expected;
    if (!ok) wrong++;
    stdout.writeln('${ok ? 'ok   ' : 'WRONG'} ${host.padRight(23)}'
        '${what.padRight(34)}${phase.padRight(10)}'
        '${(actual ?? HostOutcome.unclear).name}'
        '${ok ? '' : ', expected ${expected.name}'}');
  }

  stdout.writeln('');
  for (final MapEntry(key: host, value: (what, untrusted, trusted))
      in cases.entries) {
    row(host, what, 'untrusted', untrusted, result.untrusted[host]);
    row(host, what, 'trusted', trusted, result.trusted[host]);
  }
  row(notCalled, 'never called', 'trusted', HostOutcome.unclear,
      result.trusted[notCalled]);
  final total = cases.length * 2 + 1;
  stdout.writeln('\n${total - wrong}/$total results as expected');
  return wrong == 0 ? 0 : 1;
}

void _log(String line) => stdout.writeln('  · $line');

Never _stop(String message) {
  stderr.writeln(message);
  exit(2);
}
