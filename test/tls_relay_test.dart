import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:aegis/src/probe/host.dart';
import 'package:aegis/src/probe/network_probe.dart';
import 'package:aegis/src/probe/toolchain.dart';
import 'package:aegis/src/services/tls_relay.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

/// A ClientHello with a server name and protocols, as one TLS record.
Uint8List clientHello(String? host, List<String> protocols) {
  List<int> u16(int v) => [v >> 8, v & 255];
  List<int> extension(int type, List<int> body) =>
      [...u16(type), ...u16(body.length), ...body];
  final names = [
    for (final x in protocols) ...[x.length, ...ascii.encode(x)]
  ];
  final extensions = [
    ...extension(10, [0, 2, 0, 29]),
    if (host != null)
      ...extension(0, [
        ...u16(host.length + 3),
        0,
        ...u16(host.length),
        ...ascii.encode(host)
      ]),
    if (protocols.isNotEmpty)
      ...extension(16, [...u16(names.length), ...names]),
  ];
  final body = [
    3, 3, ...List.filled(32, 7), // version, random
    2, 1, 1, // session id
    0, 2, 0x13, 1, // cipher suites
    1, 0, // compression
    ...u16(extensions.length), ...extensions,
  ];
  final message = [1, 0, ...u16(body.length), ...body];
  return Uint8List.fromList([22, 3, 1, ...u16(message.length), ...message]);
}

void main() {
  group('ClientHello', () {
    test('reads the server name and the protocols', () {
      final hello = ClientHello.parse(
          clientHello('API.example.com', ['h2', 'http/1.1']))!;
      expect(hello.host, 'api.example.com');
      expect(hello.protocols, ['h2', 'http/1.1']);
      final bare = ClientHello.parse(clientHello(null, const []))!;
      expect(bare.host, isNull);
      expect(bare.protocols, isEmpty);
    });

    test('waits for the rest of a split one, also over two records', () {
      final whole = clientHello('api.example.com', ['h2']);
      for (var n = 0; n < whole.length; n++) {
        expect(ClientHello.parse(Uint8List.sublistView(whole, 0, n)), isNull,
            reason: '$n bytes');
      }
      final body = whole.sublist(5);
      final split = Uint8List.fromList([
        22, 3, 1, 0, 20, ...body.sublist(0, 20), //
        22, 3, 1, 0, body.length - 20, ...body.sublist(20),
      ]);
      expect(ClientHello.parse(split)!.host, 'api.example.com');
    });

    test('refuses what is not one', () {
      for (final bytes in [
        utf8.encode('GET / HTTP/1.1\r\n'),
        [22, 3, 1, 0, 4, 2, 0, 0, 0],
        [22, 3, 1, 0, 8, 1, 0, 0, 4, 3, 3, 0, 0],
      ]) {
        expect(() => ClientHello.parse(Uint8List.fromList(bytes)),
            throwsFormatException);
      }
    });
  });

  test('RecordMeter counts encrypted data however it is split', () {
    final bytes = [
      20, 3, 3, 0, 1, 1, // change cipher spec
      23, 3, 3, 0, 53, ...List.filled(53, 23), // the client's Finished
      23, 3, 3, 1, 0, ...List.filled(256, 23), // a request
    ];
    for (final size in [1, 3, 7, bytes.length]) {
      final meter = RecordMeter();
      for (var i = 0; i < bytes.length; i += size) {
        final end = i + size > bytes.length ? bytes.length : i + size;
        meter.add(bytes.sublist(i, end));
      }
      expect(meter.data, 53 + 256, reason: 'chunks of $size');
    }
    final idle = RecordMeter()..add(bytes.sublist(0, 6 + 58));
    expect(idle.data, lessThan(RecordMeter.requestBytes));
  });

  test('without a JDK, openssl makes certificates that work', () async {
    final dir = Directory.systemTemp.createTempSync('aegis-relay-test-');
    addTearDown(() => dir.deleteSync(recursive: true));
    final relay = await TlsRelay.start(
        host: SystemHost(),
        keytool: null,
        directory: dir.path,
        connectTls: (_, __) => throw const SocketException('offline'));
    addTearDown(relay.close);
    expect(await relay.createCertificates(['api.test', 'cdn.test']), isNull);
    expect(relay.caName, matches(RegExp(r'^[0-9a-f]{8}\.0$')));
    relay.begin({'api.test', 'cdn.test'});
    for (final host in ['api.test', 'cdn.test']) {
      final app = await SecureSocket.secure(
          await Socket.connect(InternetAddress.loopbackIPv4, relay.port),
          host: host,
          context: SecurityContext()..setTrustedCertificates(relay.caPath));
      expect(app.peerCertificate!.issuer, contains('Aegis network test'));
      // The relay sees the end of the handshake a little later.
      await Future<void>.delayed(const Duration(milliseconds: 200));
      app.destroy();
    }
    expect(relay.traffic.values.map((t) => t.completed), [1, 1]);
  },
      skip: File('/usr/bin/openssl').existsSync()
          ? false
          : 'no openssl on this computer');

  test('a certificate names a host as real ones do', () {
    expect({
      for (final host in [
        'api.example.com',
        'localhost',
        // Public certificates can't have a "_", so theirs are for *.
        'my_bucket.s3.example.com',
        '_x.example.com',
        '203.0.113.10',
        // Only the first part can be a *, and never right before the last.
        'a.b_c.example.com',
        'a_b.com',
        'a..b.com',
        'example.com.',
      ])
        host: certificateName(host)
    }, {
      'api.example.com': 'DNS:api.example.com',
      'localhost': 'DNS:localhost',
      'my_bucket.s3.example.com': 'DNS:*.s3.example.com',
      '_x.example.com': 'DNS:*.example.com',
      '203.0.113.10': 'IP:203.0.113.10',
      'a.b_c.example.com': null,
      'a_b.com': null,
      'a..b.com': null,
      'example.com.': null,
    });
  });

  /// The certificate names each of these as a real one would. If it didn't, an
  /// app without pinning would refuse it, which looks like pinning.
  Future<void> namesFit(String? keytool) async {
    final dir = Directory.systemTemp.createTempSync('aegis-relay-test-');
    addTearDown(() => dir.deleteSync(recursive: true));
    final relay = await TlsRelay.start(
        host: SystemHost(),
        keytool: keytool,
        directory: dir.path,
        connectTls: (_, __) => throw const SocketException('offline'));
    addTearDown(relay.close);
    const hosts = ['api.test', 'my_bucket.s3.test', '127.0.0.1'];
    expect(await relay.createCertificates(hosts), isNull);
    relay.begin(hosts.toSet());
    for (final host in hosts) {
      // Only on Apple systems does Dart accept a "_", also from a real server:
      // elsewhere it checks names itself, and refuses them.
      final checks = host == 'api.test' || Platform.isMacOS;
      final app = await SecureSocket.secure(
          await Socket.connect(InternetAddress.loopbackIPv4, relay.port),
          host: host,
          context: SecurityContext()..setTrustedCertificates(relay.caPath),
          onBadCertificate: checks ? null : (_) => true);
      // As they are in the certificate: a type, a length and the name.
      final der = latin1.decode(app.peerCertificate!.der);
      for (final name in [
        [0x82, 8, ...ascii.encode('api.test')],
        [0x82, 9, ...ascii.encode('*.s3.test')],
        [0x87, 4, 127, 0, 0, 1],
      ]) {
        expect(der, contains(latin1.decode(name)));
      }
      app.write('GET / HTTP/1.1\r\n\r\n');
      await app.flush();
      await Future<void>.delayed(const Duration(milliseconds: 200));
      app.destroy();
      final seen = relay.traffic[host]!;
      expect((seen.sent, seen.refused), (true, 0), reason: host);
    }
  }

  test('a name with "_" and an IP address fit a certificate of openssl',
      () => namesFit(null),
      skip: File('/usr/bin/openssl').existsSync()
          ? false
          : 'no openssl on this computer');

  test('an app that gives up before it gets a certificate has not refused it',
      () async {
    final dir = Directory.systemTemp.createTempSync('aegis-relay-test-');
    addTearDown(() => dir.deleteSync(recursive: true));
    final asked = Completer<void>(), answer = Completer<SecureSocket>();
    final relay = await TlsRelay.start(
        host: SystemHost(),
        keytool: null,
        directory: dir.path,
        connectTls: (_, __) {
          asked.complete();
          return answer.future;
        });
    addTearDown(relay.close);
    expect(await relay.createCertificates(['api.test']), isNull);
    relay.begin({'api.test'});
    final app = await Socket.connect(InternetAddress.loopbackIPv4, relay.port);
    app.add(clientHello('api.test', ['h2']));
    await asked.future;
    app.destroy();
    await Future<void>.delayed(const Duration(milliseconds: 200));
    answer.completeError(const SocketException('slow'));
    await Future<void>.delayed(const Duration(milliseconds: 200));
    final seen = relay.traffic['api.test']!;
    expect((seen.connections, seen.refused, seen.completed), (1, 0, 0));
  },
      skip: File('/usr/bin/openssl').existsSync()
          ? false
          : 'no openssl on this computer');

  test('without the real server, the app still gets a protocol it speaks',
      () async {
    final dir = Directory.systemTemp.createTempSync('aegis-relay-test-');
    addTearDown(() => dir.deleteSync(recursive: true));
    final relay = await TlsRelay.start(
        host: SystemHost(),
        keytool: null,
        directory: dir.path,
        // Such as a server whose certificate is not from a public CA.
        connectTls: (_, __) => throw const HandshakeException('self-signed'));
    addTearDown(relay.close);
    expect(await relay.createCertificates(['api.test']), isNull);
    for (final (offered, chosen) in [
      (['h2', 'http/1.1'], 'http/1.1'),
      (['http/1.1'], 'http/1.1'),
      // gRPC: it closes the connection without a request when it gets no h2,
      // which would look like refusing the certificate.
      (['h2'], 'h2'),
      (['grpc-exp', 'h2'], 'h2'),
      (['other'], 'other'),
      (<String>[], null),
    ]) {
      relay.begin({'api.test'});
      final app = await SecureSocket.secure(
          await Socket.connect(InternetAddress.loopbackIPv4, relay.port),
          host: 'api.test',
          onBadCertificate: (_) => true,
          supportedProtocols: offered.isEmpty ? null : offered);
      expect(app.selectedProtocol, chosen, reason: '$offered');
      app.write('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n');
      await app.flush();
      await Future<void>.delayed(const Duration(milliseconds: 200));
      app.destroy();
      expect(relay.traffic['api.test']!.sent, isTrue, reason: '$offered');
    }
  },
      skip: File('/usr/bin/openssl').existsSync()
          ? false
          : 'no openssl on this computer');

  group('with certificates', () {
    late Directory dir;
    late TlsRelay relay, real;
    late SecureServerSocket server;
    String? keytool;

    setUpAll(() async {
      final host = SystemHost();
      final java = (await Toolchain(host).findJavaHome())?.home;
      final exe = Platform.isWindows ? 'keytool.exe' : 'keytool';
      final path = java == null ? null : p.join(java, 'bin', exe);
      if (path == null || !File(path).existsSync()) return;
      keytool = path;
      dir = Directory.systemTemp.createTempSync('aegis-relay-test-');
      // The "real" server has its own CA; only its certificate files are used.
      final realDir = Directory(p.join(dir.path, 'real'))..createSync();
      real = await TlsRelay.start(
          host: host, keytool: path, directory: realDir.path);
      expect(await real.createCertificates(['api.test', 'cdn.test']), isNull);
      final leaf = p.join(realDir.path, 'network-leaf.p12');
      server = await SecureServerSocket.bind(
          InternetAddress.loopbackIPv4,
          0,
          SecurityContext()
            ..useCertificateChain(leaf, password: 'aegisprobe')
            ..usePrivateKey(leaf, password: 'aegisprobe')
            ..setAlpnProtocols(['h2', 'http/1.1'], true));
      server.listen(
          (s) => s.listen((b) => s.add([...utf8.encode('real:'), ...b]),
              onDone: s.close, onError: (_) {}),
          onError: (_) {});
      relay = await TlsRelay.start(
          host: host,
          keytool: path,
          directory: dir.path,
          connect: (_) =>
              Socket.connect(InternetAddress.loopbackIPv4, server.port),
          connectTls: (host, protocols) async => SecureSocket.secure(
              await Socket.connect(InternetAddress.loopbackIPv4, server.port),
              host: host,
              context: SecurityContext()..setTrustedCertificates(real.caPath),
              supportedProtocols: protocols));
      expect(await relay.createCertificates(['api.test', 'cdn.test']), isNull);
    });

    tearDownAll(() async {
      if (keytool == null) return;
      await relay.close();
      await real.close();
      await server.close();
      dir.deleteSync(recursive: true);
    });

    /// An app that trusts [ca], opening [host] through the relay.
    Future<SecureSocket> open(String host, String ca,
            {List<String>? protocols}) async =>
        SecureSocket.secure(
            await Socket.connect(InternetAddress.loopbackIPv4, relay.port),
            host: host,
            context: SecurityContext()..setTrustedCertificates(ca),
            supportedProtocols: protocols);

    Future<String> ask(SecureSocket s) async {
      s.write('GET / HTTP/1.1\r\n${'x' * 100}');
      final answer = utf8.decode(await s.first);
      s.destroy();
      return answer;
    }

    void needsJava() {
      if (keytool == null) markTestSkipped('no JDK on this computer');
    }

    test('a name with "_" and an IP address fit a certificate of keytool',
        () async {
      needsJava();
      if (keytool == null) return;
      await namesFit(keytool);
    });

    test('the CA gets the name Android looks for', () async {
      needsJava();
      if (keytool == null) return;
      expect(relay.caName, matches(RegExp(r'^[0-9a-f]{8}\.0$')));
      final openssl = await SystemHost().run('openssl', [
        'x509', '-in', relay.caPath, '-noout', '-subject_hash_old' //
      ]);
      if (openssl?.ok == true) expect(relay.caName, '${openssl!.out}.0');
    });

    test('passes other hosts through to the real server, unread', () async {
      needsJava();
      if (keytool == null) return;
      relay.begin({'cdn.test'});
      // Trusts only the real CA: the certificate is the server's own.
      expect(await ask(await open('api.test', real.caPath)),
          startsWith('real:GET / '));
      expect(relay.traffic.keys, ['api.test']);
      expect(relay.traffic['api.test']!.sent, isTrue);
      expect(relay.traffic['api.test']!.completed, 0);
    });

    test('a connection that is only opened has not sent a request', () async {
      needsJava();
      if (keytool == null) return;
      relay.begin(const {});
      final s = await open('api.test', real.caPath);
      await s.close();
      s.destroy();
      await Future<void>.delayed(const Duration(milliseconds: 200));
      expect(relay.traffic['api.test']!.connections, 1);
      expect(relay.traffic['api.test']!.sent, isFalse);
    });

    test('an app that accepts the swapped certificate still gets its answer',
        () async {
      needsJava();
      if (keytool == null) return;
      relay.begin({'api.test'});
      for (final protocol in ['h2', 'http/1.1']) {
        final s = await open('api.test', relay.caPath, protocols: [protocol]);
        expect(s.selectedProtocol, protocol);
        expect(await ask(s), startsWith('real:GET / '));
      }
      expect(relay.traffic['api.test']!.sent, isTrue);
      expect(relay.traffic['api.test']!.refused, 0);
    });

    test('an app that refuses it is seen refusing', () async {
      needsJava();
      if (keytool == null) return;
      relay.begin({'api.test'});
      await expectLater(
          open('api.test', real.caPath), throwsA(isA<HandshakeException>()));
      await Future<void>.delayed(const Duration(milliseconds: 200));
      final seen = relay.traffic['api.test']!;
      expect((seen.refused, seen.completed, seen.sent), (1, 0, false));
    });

    test('an app that checks after the handshake sends nothing', () async {
      needsJava();
      if (keytool == null) return;
      relay.begin({'api.test'});
      final s = await open('api.test', relay.caPath);
      await Future<void>.delayed(const Duration(milliseconds: 200));
      s.destroy();
      final seen = relay.traffic['api.test']!;
      expect((seen.refused, seen.completed, seen.sent), (0, 1, false));
    });

    test('begin forgets, and closes what was open', () async {
      needsJava();
      if (keytool == null) return;
      relay.begin(const {});
      final s = await open('api.test', real.caPath);
      final HostTraffic before = relay.traffic['api.test']!;
      relay.begin(const {});
      expect(relay.traffic, isEmpty);
      await s.drain<void>().timeout(const Duration(seconds: 5),
          onTimeout: () => fail('still open'));
      expect(before.connections, 1);
    });
  });
}
