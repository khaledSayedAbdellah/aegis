/// The iOS Simulator's side of the network test ([NetworkProbe]).
///
/// The Simulator shares this Mac's network, so nothing is redirected there:
/// a small library loaded into the app alone sends its HTTPS connections to
/// the relay. The Mac's proxy, firewall and keychain are not touched.
library;

import 'dart:io' show Directory;

import 'package:path/path.dart' as p;

import 'device.dart' show findMaestro;
import 'host.dart';
import 'ios_device.dart';
import 'network_probe.dart';

class IosNetworkDevice implements AppProcess, NetworkDevice {
  /// [app] is the Simulator build, and [executable] its program's name.
  IosNetworkDevice(this.target, this.host,
      {required this.app, required this.executable});

  final IosDevice target;
  final Host host;
  final String app, executable;

  int? _relayPort;
  String? _library, _installed, _home;
  IosCommand? _console;

  /// The process that ran before [launch].
  int? _previous;

  // --- the app ------------------------------------------------------------

  @override
  Future<void> forceStop(String package) async {
    await target.terminate(package, null);
    await _console?.close();
    _console = null;
  }

  /// Installs the app again: its files, cookies and cached answers go. The
  /// keychain stays, as it does for a user who installs an app again.
  @override
  Future<String?> clearAppData(String package) async {
    if (await target.installedApp(package) != null) {
      await target.uninstall(package);
    }
    await target.install(app);
    _installed = await target.installedApp(package);
    return _installed == null || _installed!.isEmpty
        ? 'could not find the installed app'
        : null;
  }

  @override
  Future<String> launch(String package) async {
    _previous = await pidOf(package);
    _console = await target.launch(package,
        simulatorLibrary: _library,
        simulatorEnvironment: {
          if (_relayPort case final port?) 'AEGIS_NETWORK_PORT': '$port'
        });
    return '';
  }

  @override
  Future<int?> pidOf(String package) async {
    final path = _installed;
    return path == null ? null : target.pid(path, executable);
  }

  @override
  Future<int?> waitForProcess(String package, {int timeoutSeconds = 40}) async {
    for (var i = 0; i < timeoutSeconds * 4; i++) {
      final pid = await pidOf(package);
      if (pid != null && pid != _previous) return pid;
      if (_console?.exitCode != null) return null;
      await Future<void>.delayed(const Duration(milliseconds: 250));
    }
    return null;
  }

  // --- the redirect -------------------------------------------------------

  @override
  Future<String?> startRedirect(String package, int port) async {
    final folder = Directory(p.join(target.work.path, 'network'))..createSync();
    final source = p.join(folder.path, 'redirect.c');
    final library = p.join(folder.path, 'redirect.dylib');
    host.writeBytes(source, networkRedirectSource.codeUnits);
    final build = await host.run(
        'xcrun',
        [
          '--sdk', 'iphonesimulator', 'clang', '-dynamiclib', //
          '-arch', 'arm64', '-arch', 'x86_64',
          '-mios-simulator-version-min=13.0', source, '-o', library,
        ],
        timeout: const Duration(minutes: 2));
    if (build?.ok != true) {
      return 'could not compile the redirect: ${build?.text ?? 'no xcrun'}';
    }
    final sign =
        await host.run('/usr/bin/codesign', ['-f', '-s', '-', library]);
    if (sign?.ok != true) return 'could not sign the redirect: ${sign?.text}';
    _library = library;
    _relayPort = port;
    return null;
  }

  /// The redirect lives in the app's process, so it ends with it.
  @override
  Future<String?> stopRedirect() async {
    _library = null;
    _relayPort = null;
    await _console?.close();
    _console = null;
    return null;
  }

  // --- the test CA --------------------------------------------------------

  /// Where Simulators keep the CAs a user added, by iOS version.
  static const _stores = [
    'private/var/protected/trustd/private/TrustStore.sqlite3',
    'Library/Keychains/TrustStore.sqlite3',
  ];

  /// Our CA's row, by the name inside the certificate itself: how the store
  /// writes the subject column depends on how the certificate was made.
  static const _ours = 'FROM tsettings WHERE '
      "instr(data, CAST('Aegis network test' AS BLOB)) > 0";

  Future<List<String>> _trustStores() async {
    if (_home == null) {
      final home =
          await host.run('xcrun', ['simctl', 'getenv', target.id, 'HOME']);
      if (home?.ok != true || !p.isAbsolute(home!.out)) {
        throw StateError('could not find the Simulator\'s files');
      }
      _home = home.out;
    }
    return [
      for (final store in _stores)
        // A path on the Simulator's Mac, wherever this runs.
        if (host.fileExists(p.posix.join(_home!, store)))
          p.posix.join(_home!, store)
    ];
  }

  Future<Proc?> _sql(String store, String statement) =>
      host.run('/usr/bin/sqlite3', ['-cmd', '.timeout 5000', store, statement],
          timeout: const Duration(seconds: 20));

  @override
  Future<String?> trustCa(String pemPath, String name) async {
    final add = await host.run(
        'xcrun', ['simctl', 'keychain', target.id, 'add-root-cert', pemPath]);
    if (add?.ok != true) return 'could not add the test CA: ${add?.text}';
    return await seesCa(0, name)
        ? null
        : 'could not find the test CA after adding it';
  }

  /// `simctl` can only reset the whole keychain, so this removes the one row.
  /// The app stops trusting the CA at its next launch.
  @override
  Future<String?> untrustCa() async {
    for (final store in await _trustStores()) {
      final result =
          await _sql(store, 'DELETE $_ours; SELECT count(*) $_ours;');
      if (result?.ok != true || result!.out != '0') {
        return 'could not remove the test CA: ${result?.text}';
      }
    }
    return null;
  }

  @override
  Future<bool> seesCa(int pid, String name) async {
    for (final store in await _trustStores()) {
      final result = await _sql(store, 'SELECT count(*) $_ours;');
      if ((int.tryParse(result?.out ?? '') ?? 0) > 0) return true;
    }
    return false;
  }

  // --- the flow -----------------------------------------------------------

  @override
  Future<String?> runFlow(String path) async {
    final maestro = findMaestro(host);
    if (maestro == null) return 'Maestro is not installed';
    if (!host.fileExists(path)) return 'not found: $path';
    final running = _installed;
    final before =
        running == null ? null : await target.pid(running, executable);
    final result = await host.run(
        maestro, ['--device', target.id, 'test', path],
        timeout: const Duration(minutes: 5));
    // Its output can repeat what the flow typed, such as a password.
    if (result == null) return 'Maestro did not finish';
    final after =
        running == null ? null : await target.pid(running, executable);
    if (after != null && after != before) {
      // The new process doesn't have the redirect.
      return 'it started the app again; '
          'use "launchApp: {stopApp: false}" in the flow';
    }
    return result.ok
        ? null
        : 'Maestro stopped with exit code ${result.exitCode}';
  }
}

/// Loaded into the app only. TCP to port 443 goes to the relay; HTTP/3 and
/// IPv6 would go around it, so they fail and the app falls back to TCP over
/// IPv4, as on the Android emulator.
const networkRedirectSource = r'''
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static int relay;

// 0: not ours, 1: go to *out instead, -1: refuse.
static int route(int fd, const struct sockaddr *to, struct sockaddr_in *out) {
  if (!relay || !to) return 0;
  in_port_t port = 0;
  if (to->sa_family == AF_INET) port = ((const struct sockaddr_in *)to)->sin_port;
  if (to->sa_family == AF_INET6) port = ((const struct sockaddr_in6 *)to)->sin6_port;
  if (ntohs(port) != 443) return 0;
  int type = 0, none = 0;
  socklen_t size = sizeof type;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size)) return 0;
  if (type != SOCK_STREAM || to->sa_family != AF_INET) return -1;
  // A socket tied to Wi-Fi can't reach this computer's own address.
  setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &none, sizeof none);
  memset(out, 0, sizeof *out);
  out->sin_len = sizeof *out;
  out->sin_family = AF_INET;
  out->sin_port = htons(relay);
  out->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  return 1;
}

static int aegis_connect(int fd, const struct sockaddr *to, socklen_t size) {
  struct sockaddr_in local;
  switch (route(fd, to, &local)) {
    case 0: return connect(fd, to, size);
    case 1: return connect(fd, (struct sockaddr *)&local, sizeof local);
  }
  errno = EHOSTUNREACH;
  return -1;
}

static int aegis_connectx(int fd, const sa_endpoints_t *ends, sae_associd_t id,
                          unsigned flags, const struct iovec *data,
                          unsigned count, size_t *sent, sae_connid_t *conn) {
  struct sockaddr_in local;
  switch (route(fd, ends ? ends->sae_dstaddr : 0, &local)) {
    case 0: return connectx(fd, ends, id, flags, data, count, sent, conn);
    case 1: {
      sa_endpoints_t to = {0};
      to.sae_dstaddr = (struct sockaddr *)&local;
      to.sae_dstaddrlen = sizeof local;
      return connectx(fd, &to, id, flags, data, count, sent, conn);
    }
  }
  errno = EHOSTUNREACH;
  return -1;
}

#define INTERPOSE(mine, original) \
  __attribute__((used, section("__DATA,__interpose"))) static struct { \
    const void *a, *b; \
  } interpose_##original = {(const void *)&mine, (const void *)&original};
INTERPOSE(aegis_connect, connect)
INTERPOSE(aegis_connectx, connectx)

__attribute__((constructor)) static void setup(void) {
  const char *port = getenv("AEGIS_NETWORK_PORT");
  relay = port ? atoi(port) : 0;
}
''';
