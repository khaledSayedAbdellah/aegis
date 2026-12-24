/// The iOS Simulator's side of the network test.
library;

import 'dart:io';

import 'package:aegis/src/config.dart';
import 'package:aegis/src/probe/host.dart';
import 'package:aegis/src/probe/ios_device.dart';
import 'package:aegis/src/probe/ios_network_device.dart';
import 'package:aegis/src/probe/ios_target.dart';
import 'package:aegis/src/l10n/messages.g.dart';
import 'package:aegis/src/services/ios_probe.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import 'support/fake_host.dart';

const _id = '48766F82-193C-4F0D-B345-F76B08947DA2';
const _home = '/sim/data';
const _store = '$_home/private/var/protected/trustd/private/TrustStore.sqlite3';

class FakeIos implements IosDevice {
  FakeIos(this.work);
  @override
  final Directory work;
  @override
  String get id => _id;
  final calls = <String>[];
  String? installed = '/containers/1/Runner.app';
  final pids = <int?>[];

  @override
  Future<String?> installedApp(String bundle) async => installed;
  @override
  Future<void> uninstall(String bundle) async {
    calls.add('uninstall');
    installed = null;
  }

  @override
  Future<void> install(String app) async {
    calls.add('install $app');
    installed = '/containers/2/Runner.app';
  }

  @override
  Future<int?> pid(String appPath, String executable, {int? previous}) async {
    calls.add('pid $appPath/$executable');
    return pids.length > 1 ? pids.removeAt(0) : pids.firstOrNull;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  late Directory dir;
  late FakeIos ios;
  late FakeHost host;
  late IosNetworkDevice device;
  setUp(() {
    dir = Directory.systemTemp.createTempSync('aegis_');
    addTearDown(() => dir.deleteSync(recursive: true));
    ios = FakeIos(dir);
    host = FakeHost()
      ..answer('xcrun', ['simctl', 'getenv', _id, 'HOME'], stdout: '$_home\n');
    device = IosNetworkDevice(ios, host,
        app: '/build/Runner.app', executable: 'Runner');
  });

  test('installs the app again to clear its data, and follows the new copy',
      () async {
    ios.pids.add(7);
    expect(await device.clearAppData('com.x'), isNull);
    expect(ios.calls, ['uninstall', 'install /build/Runner.app']);
    expect(await device.pidOf('com.x'), 7);
    expect(ios.calls.last, 'pid /containers/2/Runner.app/Runner');
  });

  test('a redirect that does not compile is a reason', () async {
    host.installed.add('/usr/bin/codesign');
    expect(await device.startRedirect('com.x', 5000),
        contains('could not compile'));
    host.installed.add('xcrun');
    expect(await device.startRedirect('com.x', 5000), isNull);
    expect(host.readText(p.join(dir.path, 'network', 'redirect.c')),
        contains('INTERPOSE(aegis_connectx, connectx)'));
  });

  group('the test CA', () {
    String sql(String statement) =>
        '/usr/bin/sqlite3 -cmd .timeout 5000 $_store $statement';
    const ours = 'FROM tsettings WHERE '
        "instr(data, CAST('Aegis network test' AS BLOB)) > 0";
    void answer(String statement, String out) =>
        host.commands[sql(statement)] = Proc(0, '$out\n', '');

    test('is only trusted when it is really in the store', () async {
      host.answer(
          'xcrun', ['simctl', 'keychain', _id, 'add-root-cert', '/ca.pem']);
      expect(await device.trustCa('/ca.pem', ''), contains('could not find'));
      host.addFile(_store);
      answer('SELECT count(*) $ours;', '0');
      expect(await device.trustCa('/ca.pem', ''), contains('could not find'));
      answer('SELECT count(*) $ours;', '1');
      expect(await device.trustCa('/ca.pem', ''), isNull);
    });

    test('must be gone afterwards', () async {
      // A Simulator that never had an added CA has no store.
      expect(await device.untrustCa(), isNull);
      host.addFile(_store);
      answer('DELETE $ours; SELECT count(*) $ours;', '1');
      expect(await device.untrustCa(), contains('could not remove'));
      answer('DELETE $ours; SELECT count(*) $ours;', '0');
      expect(await device.untrustCa(), isNull);
    });

    test('is the only row removed, in a real store', () async {
      final store = File(p.join(
          dir.path, 'private/var/protected/trustd/private/TrustStore.sqlite3'))
        ..parent.createSync(recursive: true);
      Future<String> run(String statement) async {
        final r =
            await Process.run('/usr/bin/sqlite3', [store.path, statement]);
        return '${r.stdout}${r.stderr}'.trim();
      }

      await run('CREATE TABLE tsettings(sha256 BLOB, subj BLOB, data BLOB);'
          "INSERT INTO tsettings VALUES (x'01', x'00', x'3082"
          "${'Aegis network test'.codeUnits.map((c) => c.toRadixString(16)).join()}00ff');"
          "INSERT INTO tsettings VALUES (x'02', x'00', x'308200ff');");
      final real =
          IosNetworkDevice(ios, _RealSqlite(dir.path), app: '', executable: '');
      expect(await real.seesCa(1, ''), isTrue);
      expect(await real.untrustCa(), isNull);
      expect(await real.seesCa(1, ''), isFalse);
      expect(await run('SELECT hex(sha256) FROM tsettings;'), '02');
    }, testOn: 'mac-os');
  });

  group('a flow', () {
    const maestro = '/Users/dev/.maestro/bin/maestro';
    setUp(() async {
      host
        ..addFile(maestro)
        ..addFile('/p/login.yaml');
      await device.clearAppData('com.x');
    });
    void ends(int code) =>
        host.answer(maestro, ['--device', _id, 'test', '/p/login.yaml'],
            code: code, stdout: 'typed hunter2');

    test('that starts the app again would go around the relay', () async {
      ends(0);
      ios.pids.addAll([7, 8]);
      expect(await device.runFlow('/p/login.yaml'), contains('stopApp: false'));
    });
    test('that fails says so without its output', () async {
      ios.pids.add(7);
      ends(0);
      expect(await device.runFlow('/p/login.yaml'), isNull);
      ends(1);
      expect(await device.runFlow('/p/login.yaml'),
          'Maestro stopped with exit code 1');
    });
  });

  test('a physical iPhone is told to use the Simulator', () async {
    final config = AegisConfig.parse('ios_control_device: stock-device');
    final outcome = await runIosProbe('unused.ipa',
        selection: resolveIosProbeSelection(
            config: config, project: '.', target: IosTarget.device),
        config: config,
        projectRoot: '.',
        only: {'network'});
    expect(outcome.skippedOf('en'), En.networkNeedsSimulator);
  }, testOn: 'mac-os');
}

/// Runs sqlite3 for real, on a Simulator whose files are in [home].
class _RealSqlite extends SystemHost {
  _RealSqlite(this.simulator);
  final String simulator;
  @override
  Future<Proc?> run(String exe, List<String> args,
      {Map<String, String>? environment,
      String? input,
      Duration? timeout}) async {
    if (exe == 'xcrun') return Proc(0, simulator, '');
    return super.run(exe, args);
  }
}
