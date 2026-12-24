/// Checks the network test (AEG-R09) on a real app and device: network_app
/// calls each host with a different kind of TLS setup, and aegis must say the
/// right thing about every one.
///
///     dart run benchmark/network.dart         # on the Android emulator
///     dart run benchmark/network.dart --ios   # on an iOS Simulator
///
/// 1. Updates network_app/assets/pins.json (network_pins.dart) and builds the
///    app, so the pins fit the certificates the hosts have today.
/// 2. Opens the app with nothing changed: every call must work. A wrong pin
///    also refuses a swapped certificate, and would look like a right one.
/// 3. Runs the probe and compares.
///
/// Needs Flutter, and `aegis setup --android` or Xcode. Exits with code 1 when
/// a result differs, and 2 when it could not run.
library;

import 'dart:convert';
import 'dart:ffi' show Abi;
import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:aegis/src/probe/device.dart';
import 'package:aegis/src/probe/host.dart';
import 'package:aegis/src/probe/ios_device.dart';
import 'package:aegis/src/probe/ios_target.dart';
import 'package:aegis/src/probe/toolchain.dart';
import 'package:aegis/src/services/android_probe.dart';
import 'package:aegis/src/services/ios_probe.dart';
import 'package:path/path.dart' as p;

import 'network_pins.dart' show updatePins;

const accepted = HostOutcome.accepted, refused = HostOutcome.refused;

/// What the app does with a certificate no device trusts, and with one the
/// device trusts, which only pinning refuses.
typedef Case = (String, HostOutcome untrusted, HostOutcome trusted);

const _both = <String, Case>{
  'example.com': ('Dart, no pinning', refused, accepted),
  'www.example.com': ('Dart, accepts any certificate', accepted, accepted),
  'example.net': ('Dart, compares in the callback', refused, accepted),
  'www.example.net': ('Dart, SecurityContext', refused, refused),
  'www.iana.org': ('http_certificate_pinning', refused, refused),
};
const androidCases = <String, Case>{
  ..._both,
  'example.org': ('Dart, pinned in Android config', refused, accepted),
  'www.example.org': ('Kotlin, pinned in Android config', refused, refused),
  'example.edu': ('OkHttp, no pinning', refused, accepted),
  'www.example.edu': ('OkHttp, CertificatePinner', refused, refused),
};
const iosCases = <String, Case>{
  ..._both,
  // Dart leaves the check to iOS, which knows the pins of Info.plist.
  'example.org': ('Dart, NSPinnedDomains', refused, refused),
  'www.example.org': ('URLSession, NSPinnedDomains', refused, refused),
  'example.edu': ('URLSession, no pinning', refused, accepted),
  'www.example.edu': ('URLSession, delegate', refused, refused),
};

/// Pinned in the settings, but the app never calls it.
const notCalled = 'not-called.example.com';

const _package = 'dev.aegis.benchmark.network_app';
const _bundle = 'dev.aegis.benchmark.networkApp';
final _app = p.join(p.dirname(p.fromUri(Platform.script)), 'network_app');

Future<void> main(List<String> args) async {
  if (args.isNotEmpty && (args.length > 1 || args.single != '--ios')) {
    _stop('Usage: dart run benchmark/network.dart [--ios]');
  }
  exit(args.isEmpty ? await _android() : await _ios());
}

AegisConfig _config(Map<String, Case> cases) => AegisConfig(
    networkTest: NetworkTestConfig(pinnedHosts: [...cases.keys, notCalled]));

/// `flutter build` with today's pins.
Future<void> _build(List<String> args) async {
  try {
    final changed = await updatePins(File(p.join(_app, 'assets', 'pins.json')));
    _log(changed.isEmpty
        ? 'pins: up to date'
        : 'pins: updated for ${changed.join(', ')}');
  } on IOException catch (e) {
    _stop('Could not read a certificate: $e');
  }
  _log('building the app…');
  final build = await Process.run('flutter', ['build', ...args],
      workingDirectory: _app, runInShell: Platform.isWindows);
  if (build.exitCode != 0) _stop('${build.stdout}\n${build.stderr}');
}

// --- Android --------------------------------------------------------------

Future<int> _android() async {
  final host = SystemHost();
  final tools = await ProbeTools.resolve(host, Toolchain(host));
  final missing = tools.missing(only: {'network'});
  if (missing.isNotEmpty) {
    _stop('Missing: ${missing.join(', ')}. Run: aegis setup --android');
  }
  final arm = '${Abi.current()}'.endsWith('arm64');
  await _build([
    'apk', '--release', //
    '--target-platform', arm ? 'android-arm64' : 'android-x64',
  ]);
  final apk =
      p.join(_app, 'build', 'app', 'outputs', 'flutter-apk', 'app-release.apk');

  // Started here, so the probe finds it running and leaves it to this script.
  final device = Device(host, tools);
  final logs = Directory.systemTemp.createTempSync('aegis_benchmark_');
  try {
    final problem = await device.bootEmulator(
            log: _log, logPath: p.join(logs.path, 'emulator.log')) ??
        await _worksOnAndroid(device, apk);
    if (problem != null) {
      stderr.writeln(problem);
      return 2;
    }
    return _compare(
        androidCases,
        await runAndroidProbe(apk,
            log: _log,
            config: _config(androidCases),
            projectRoot: _app,
            only: {'network'}));
  } finally {
    await device.shutdownIfStarted();
    logs.deleteSync(recursive: true);
  }
}

Future<String?> _worksOnAndroid(Device device, String apk) async {
  await device.uninstall(_package);
  final install = await device.install(apk);
  if (install != null) return install;
  try {
    await device.clearLogcat();
    await device.launch(_package);
    return await _everyCallWorks(androidCases, device.logcat);
  } finally {
    await device.uninstall(_package);
  }
}

// --- iOS ------------------------------------------------------------------

Future<int> _ios() async {
  if (!Platform.isMacOS) _stop('The iOS Simulator needs a Mac with Xcode.');
  final simulator = await _simulator();
  await _build(['ios', '--simulator', '--debug']);
  final app = p.join(_app, 'build', 'ios', 'iphonesimulator', 'Runner.app');

  final work = Directory.systemTemp.createTempSync('aegis_benchmark_');
  try {
    if (!simulator.booted) {
      _log('starting the Simulator…');
      await _run('xcrun', ['simctl', 'bootstatus', simulator.id, '-b']);
    }
    final problem =
        await _worksOnIos(IosDevice(simulator.id, work, simulator: true), app);
    if (problem != null) {
      stderr.writeln(problem);
      return 2;
    }
    // The probe starts from an IPA, and tests the Simulator build of the same
    // app. A second build for a device would test nothing more, so this IPA is
    // the Simulator build, marked as one for a device.
    final payload = p.join(work.path, 'Payload');
    final ipa = p.join(work.path, 'app.ipa');
    await _run('/usr/bin/ditto', [app, p.join(payload, 'Runner.app')]);
    final program = p.join(payload, 'Runner.app', 'Runner');
    await _run('xcrun', [
      'vtool', '-set-build-version', 'ios', '15.0', '15.0', '-replace', //
      '-output', program, program,
    ]);
    await _run('/usr/bin/ditto', ['-c', '-k', '--keepParent', payload, ipa]);
    final config = _config(iosCases);
    return _compare(
        iosCases,
        await runIosProbe(ipa,
            selection: resolveIosProbeSelection(
                config: config,
                project: _app,
                simulatorId: simulator.id,
                simulatorApp: app),
            config: config,
            projectRoot: _app,
            only: {'network'},
            log: _log));
  } finally {
    if (!simulator.booted) {
      await Process.run('xcrun', ['simctl', 'shutdown', simulator.id]);
    }
    work.deleteSync(recursive: true);
  }
}

/// The booted iPhone Simulator, else the most used one: a new one takes a
/// gigabyte at its first start.
Future<({String id, bool booted})> _simulator() async {
  final list = jsonDecode(
          await _run('xcrun', ['simctl', 'list', 'devices', 'available', '-j']))
      as Map;
  final phones = [
    for (final MapEntry(:key, :value) in (list['devices'] as Map).entries)
      if ('$key'.contains('SimRuntime.iOS-'))
        for (final d in (value as List).cast<Map>())
          if ('${d['name']}'.startsWith('iPhone'))
            (
              id: '${d['udid']}',
              booted: d['state'] == 'Booted',
              size: d['dataPathSize'] as int? ?? 0
            )
  ]..sort((a, b) => b.size.compareTo(a.size));
  if (phones.isEmpty) _stop('No iPhone Simulator. Add one in Xcode.');
  final phone = phones.firstWhere((d) => d.booted, orElse: () => phones.first);
  return (id: phone.id, booted: phone.booted);
}

Future<String> _run(String program, List<String> args) async {
  final result = await Process.run(program, args);
  if (result.exitCode != 0) {
    throw ProcessException(program, args, '${result.stderr}', result.exitCode);
  }
  return '${result.stdout}';
}

Future<String?> _worksOnIos(IosDevice device, String app) async {
  if (await device.installedApp(_bundle) != null) {
    await device.uninstall(_bundle);
  }
  await device.install(app);
  final console = await device.launch(_bundle);
  try {
    return await _everyCallWorks(iosCases,
        () async => [...console.linesAfter(0), ...console.errors].join('\n'));
  } finally {
    await device.terminate(_bundle, null);
    await console.close();
    await device.uninstall(_bundle);
  }
}

// --- both -----------------------------------------------------------------

/// Null when every call of the app succeeds with nothing changed.
Future<String?> _everyCallWorks(
    Map<String, Case> cases, Future<String> Function() log) async {
  _log('opening the app with nothing changed…');
  final results = <String, String>{};
  for (var i = 0; i < 30 && results.length < cases.length; i++) {
    await Future<void>.delayed(const Duration(seconds: 1));
    for (final m
        in RegExp(r'NETBENCH (\S+) (OK|FAIL.*)').allMatches(await log())) {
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
}

int _compare(Map<String, Case> cases, ProbeOutcome outcome) {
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
