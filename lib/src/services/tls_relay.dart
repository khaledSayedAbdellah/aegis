/// The relay of the network test: a server on 127.0.0.1 the tested app is
/// sent to. It reads the server name of each TLS connection, then either
/// passes the bytes on unread, or answers with its own certificate and
/// forwards to the real server.
///
/// Nothing the app sends is stored, logged or reported: only that a request
/// was sent.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show md5;
import 'package:path/path.dart' as p;

import '../probe/host.dart';
import '../probe/network_probe.dart';

/// The server name and protocols a TLS client asks for.
class ClientHello {
  const ClientHello(this.host, this.protocols);
  final String? host;
  final List<String> protocols;

  /// Reads the first bytes of a connection. Null when more are needed; a
  /// [FormatException] when they aren't a TLS ClientHello.
  static ClientHello? parse(Uint8List b) {
    final handshake = BytesBuilder();
    var o = 0;
    if (b.isNotEmpty && b[0] != 22) throw const FormatException('Not TLS');
    while (o + 5 <= b.length && b[o] == 22) {
      final n = b[o + 3] << 8 | b[o + 4];
      if (o + 5 + n > b.length) break;
      handshake.add(Uint8List.sublistView(b, o + 5, o + 5 + n));
      o += 5 + n;
    }
    final h = handshake.takeBytes();
    if (h.length < 4) return null;
    if (h[0] != 1) throw const FormatException('Not a ClientHello');
    final end = 4 + (h[1] << 16 | h[2] << 8 | h[3]);
    if (h.length < end) return null;
    try {
      return _fields(Uint8List.sublistView(h, 0, end));
    } on RangeError {
      throw const FormatException('Malformed ClientHello');
    }
  }

  static ClientHello _fields(Uint8List h) {
    int u16(int i) => h[i] << 8 | h[i + 1];
    var i = 4 + 2 + 32; // type and length, version, random
    i += 1 + h[i]; // session id
    i += 2 + u16(i); // cipher suites
    i += 1 + h[i]; // compression methods
    String? host;
    final protocols = <String>[];
    if (i + 2 <= h.length) {
      final end = i + 2 + u16(i);
      i += 2;
      while (i + 4 <= end) {
        final type = u16(i), length = u16(i + 2);
        i += 4;
        if (type == 0 && length > 5) {
          final name = ascii.decode(h.sublist(i + 5, i + 5 + u16(i + 3)),
              allowInvalid: true);
          host = name.toLowerCase();
        } else if (type == 16) {
          for (var q = i + 2; q < i + length; q += 1 + h[q]) {
            protocols.add(ascii.decode(h.sublist(q + 1, q + 1 + h[q]),
                allowInvalid: true));
          }
        }
        i += length;
      }
    }
    return ClientHello(host, protocols);
  }
}

/// Counts the encrypted data a client sends, from the TLS record headers.
class RecordMeter {
  /// A TLS 1.3 client ends its handshake with one such record (up to 69
  /// bytes) and closes with another (19); a request is far larger.
  static const requestBytes = 110;

  int data = 0;
  final _header = <int>[];
  int _left = 0;

  void add(List<int> bytes) {
    for (var i = 0; i < bytes.length;) {
      if (_left > 0) {
        final n = _left < bytes.length - i ? _left : bytes.length - i;
        _left -= n;
        i += n;
        continue;
      }
      _header.add(bytes[i++]);
      if (_header.length == 5) {
        _left = _header[3] << 8 | _header[4];
        if (_header[0] == 23) data += _left;
        _header.clear();
      }
    }
  }
}

class TlsRelay implements TrafficRelay {
  TlsRelay._(this._server, this.host, this.keytool, this.directory,
      this._connect, this._connectTls);

  static const _openssl = '/usr/bin/openssl';

  static Future<TlsRelay> start(
      {required Host host,
      required String? keytool,
      required String directory,
      Future<Socket> Function(String host)? connect,
      Future<SecureSocket> Function(String host, List<String> protocols)?
          connectTls}) async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    const timeout = Duration(seconds: 15);
    final relay = TlsRelay._(
        server,
        host,
        keytool,
        directory,
        connect ?? (h) => Socket.connect(h, 443, timeout: timeout),
        connectTls ??
            (h, protocols) => SecureSocket.connect(h, 443,
                supportedProtocols: protocols,
                // Shorter: the app waits for this before its handshake.
                timeout: const Duration(seconds: 5)));
    server.listen(relay._accept, onError: (_) {});
    return relay;
  }

  static const _password = 'aegisprobe';

  /// More than any app opens at launch; a certificate has to name them all.
  static const _maxHosts = 100;

  final ServerSocket _server;
  final Host host;

  /// From the JDK that Android needs. Without one, the certificates are made
  /// with the openssl every Mac has.
  final String? keytool;

  /// The probe's temporary folder: the keys are deleted with it.
  final String directory;
  final Future<Socket> Function(String host) _connect;
  final Future<SecureSocket> Function(String host, List<String> protocols)
      _connectTls;

  Set<String> _intercept = const {};
  final _open = <Socket>{};

  @override
  Map<String, HostTraffic> traffic = {};
  @override
  int unnamed = 0;

  @override
  int get port => _server.port;

  String _file(String name) => p.join(directory, name);
  @override
  String get caPath => _file('network-ca.pem');
  @override
  late String caName;

  @override
  void begin(Set<String> intercept) {
    _closeOpen();
    _intercept = intercept;
    traffic = {};
    unnamed = 0;
  }

  void _closeOpen() {
    for (final s in _open.toList()) {
      s.destroy();
    }
    _open.clear();
  }

  @override
  Future<void> close() async {
    _closeOpen();
    await _server.close();
  }

  T _track<T extends Socket>(T socket) {
    _open.add(socket);
    // A reset connection is an ordinary end here, not an error to throw.
    socket.done
        .then((_) {}, onError: (_) {})
        .whenComplete(() => _open.remove(socket));
    return socket;
  }

  void _accept(Socket client) {
    _track(client);
    final buffer = BytesBuilder();
    // Belongs to the phase it was opened in, even if it ends in the next.
    final seen = traffic;
    var decided = false;
    late final StreamSubscription<Uint8List> sub;
    sub = client.listen(
        (bytes) {
          if (decided) return;
          buffer.add(bytes);
          final first = buffer.toBytes();
          final ClientHello? hello;
          try {
            hello = ClientHello.parse(first);
          } on FormatException {
            decided = true;
            client.destroy();
            return;
          }
          if (hello == null) {
            if (first.length > 64 * 1024) client.destroy();
            return;
          }
          decided = true;
          sub.pause();
          final name = hello.host;
          if (name == null || !RegExp(r'^[a-z0-9._-]+$').hasMatch(name)) {
            unnamed++;
            client.destroy();
            return;
          }
          final entry = seen[name] ??= HostTraffic();
          entry.connections++;
          unawaited((_intercept.contains(name)
                  ? _answer(client, sub, first, hello, name, entry)
                  : _pass(client, sub, first, name, entry))
              .catchError((Object _) => client.destroy()));
        },
        onError: (_) {},
        onDone: () {
          if (!decided) client.destroy();
        });
  }

  /// Copies the connection to the real server, unread.
  Future<void> _pass(Socket client, StreamSubscription<Uint8List> sub,
      Uint8List first, String name, HostTraffic entry) async {
    final server = _track(await _connect(name));
    final meter = RecordMeter();
    server.add(first);
    sub
      ..onData((bytes) {
        meter.add(bytes);
        if (meter.data > RecordMeter.requestBytes) entry.sent = true;
        server.add(bytes);
      })
      ..onDone(() => _end(server))
      ..onError((_) => server.destroy());
    server.listen(client.add,
        onDone: () => _end(client), onError: (_) => client.destroy());
    sub.resume();
  }

  /// Answers with the relay's certificate. The real server is asked first, so
  /// the app gets the protocol it would have got.
  Future<void> _answer(
      Socket client,
      StreamSubscription<Uint8List> sub,
      Uint8List first,
      ClientHello hello,
      String name,
      HostTraffic entry) async {
    // An app that gives up while the real server is asked has not seen the
    // certificate, so it did not refuse it.
    var gone = false;
    final early = BytesBuilder()..add(first);
    sub
      ..onData(early.add)
      ..onDone(() => gone = true)
      ..onError((_) => gone = true)
      ..resume();
    SecureSocket? server;
    try {
      server = _track(await _connectTls(name, hello.protocols));
    } catch (_) {
      // Not reachable: whether the app accepts can still be seen.
    }
    if (gone) {
      server?.destroy();
      client.destroy();
      return;
    }
    sub.pause();
    // An app that speaks only HTTP/2 hangs up when it isn't chosen, which would
    // look like refusing the certificate.
    final offered = hello.protocols;
    final protocol = server != null
        ? server.selectedProtocol
        : ['http/1.1', 'h2'].where(offered.contains).firstOrNull ??
            offered.firstOrNull;
    final SecureSocket secure;
    try {
      secure = _track(await SecureSocket.secureServer(
          client, _context(protocol),
          bufferedData: early.takeBytes()));
    } on TlsException {
      entry.refused++;
      server?.destroy();
      return;
    } on SocketException {
      entry.refused++;
      server?.destroy();
      return;
    }
    entry.completed++;
    secure.listen((bytes) {
      entry.sent = true;
      server?.add(bytes);
    }, onDone: () {
      if (server != null) _end(server);
    }, onError: (_) => server?.destroy());
    server?.listen(secure.add,
        onDone: () => _end(secure), onError: (_) => secure.destroy());
  }

  /// Sends what is still waiting, then closes.
  static void _end(Socket socket) => unawaited(socket
      .close()
      .then((_) => socket.destroy(), onError: (_) => socket.destroy()));

  SecurityContext _context(String? protocol) {
    final context = SecurityContext();
    if (keytool == null) {
      context
        ..useCertificateChain(_file('network.pem'))
        ..usePrivateKey(_file('network-leaf.key'));
    } else {
      context
        ..useCertificateChain(_file('network-leaf.p12'), password: _password)
        ..usePrivateKey(_file('network-leaf.p12'), password: _password);
    }
    // On the server side the protocol is read from the context only.
    if (protocol != null) context.setAlpnProtocols([protocol], true);
    return context;
  }

  // --- certificates -------------------------------------------------------

  @override
  Future<String?> createCertificates(List<String> hosts) async {
    if (hosts.length > _maxHosts) {
      return 'the app reached ${hosts.length} hosts';
    }
    final error = await (keytool == null
        ? _withOpenssl(hosts)
        : _withKeytool(keytool!, hosts));
    if (error == null) caName = androidCaName(host.readText(caPath));
    return error;
  }

  static String _names(List<String> hosts) =>
      hosts.map(certificateName).nonNulls.toSet().join(',');

  Future<String?> _withOpenssl(List<String> hosts) async {
    final config = _file('network.cnf'), request = _file('network-leaf.csr');
    final caKey = _file('network-ca.key'), leafKey = _file('network-leaf.key');
    host.writeText(config, '''
[req]
distinguished_name = name
[name]
[ca]
basicConstraints = critical,CA:true
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[leaf]
basicConstraints = CA:false
extendedKeyUsage = serverAuth
subjectAltName = ${_names(hosts)}
''');
    const key = ['-newkey', 'rsa:2048', '-nodes', '-sha256'];
    for (final args in [
      [
        'req', '-x509', ...key, '-config', config, '-extensions', 'ca', //
        '-subj', '/CN=Aegis network test', '-days', '30',
        '-keyout', caKey, '-out', caPath
      ],
      [
        'req', '-new', ...key, '-config', config, //
        '-subj', '/CN=Aegis network test server',
        '-keyout', leafKey, '-out', request
      ],
      [
        'x509', '-req', '-sha256', '-in', request, '-CA', caPath, //
        '-CAkey', caKey, '-set_serial', '${hosts.length + 1}', '-days', '30',
        '-extfile', config, '-extensions', 'leaf', '-out', _file('network.pem')
      ],
    ]) {
      final r =
          await host.run(_openssl, args, timeout: const Duration(seconds: 30));
      if (r?.ok != true) {
        return 'openssl ${args.first} failed: ${r?.text ?? 'not found'}';
      }
    }
    return null;
  }

  Future<String?> _withKeytool(String keytool, List<String> hosts) async {
    Future<String?> run(List<String> args) async {
      final r = await host.run(
          keytool, [...args, '-storepass', _password, '-storetype', 'PKCS12'],
          timeout: const Duration(seconds: 30));
      return r?.ok == true
          ? null
          : 'keytool ${args.first} failed: ${r?.text ?? 'not found'}';
    }

    final ca = _file('network-ca.p12'), leaf = _file('network-leaf.p12');
    final request = _file('network-leaf.csr'), signed = _file('network.pem');
    // The emulator's clock can be a little behind this computer's.
    const dates = ['-startdate', '-1d', '-validity', '30'];
    const key = ['-keyalg', 'RSA', '-keysize', '2048', ...dates];
    for (final args in [
      [
        '-genkeypair', '-alias', 'ca', '-keystore', ca, ...key, //
        '-dname', 'CN=Aegis network test',
        '-ext', 'bc:c=ca:true', '-ext', 'ku:c=keyCertSign,cRLSign'
      ],
      ['-exportcert', '-rfc', '-alias', 'ca', '-keystore', ca, '-file', caPath],
      [
        '-genkeypair', '-alias', 'leaf', '-keystore', leaf, ...key, //
        '-dname', 'CN=Aegis network test server'
      ],
      ['-certreq', '-alias', 'leaf', '-keystore', leaf, '-file', request],
      [
        '-gencert', '-rfc', '-alias', 'ca', '-keystore', ca, ...dates, //
        '-infile', request, '-outfile', signed,
        '-ext', 'eku=serverAuth',
        '-ext', 'san=${_names(hosts)}'
      ],
      [
        '-importcert', '-noprompt', '-alias', 'ca', '-keystore', leaf, //
        '-file', caPath
      ],
      [
        '-importcert', '-noprompt', '-alias', 'leaf', '-keystore', leaf, //
        '-file', signed
      ],
    ]) {
      final error = await run(args);
      if (error != null) return error;
    }
    return null;
  }
}

/// The file name of a CA in Android's trust store: the first four bytes, last
/// first, of the MD5 of its subject (`openssl x509 -subject_hash_old`).
String androidCaName(String pem) {
  final body =
      RegExp(r'-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----')
          .firstMatch(pem)?[1];
  if (body == null) throw const FormatException('Not a PEM certificate');
  final der = base64.decode(body.replaceAll(RegExp(r'\s'), ''));
  // (content start, end) of the element at [i].
  (int, int) element(int i) {
    var length = der[i + 1], start = i + 2;
    if (length >= 0x80) {
      final n = length & 0x7f;
      length = 0;
      for (var k = 0; k < n; k++) {
        length = length << 8 | der[start++];
      }
    }
    return (start, start + length);
  }

  var i = element(element(0).$1).$1; // Certificate, TBSCertificate
  if (der[i] == 0xa0) i = element(i).$2; // version
  // serial number, signature, issuer, validity
  for (var k = 0; k < 4; k++) {
    i = element(i).$2;
  }
  final hash = md5.convert(der.sublist(i, element(i).$2)).bytes;
  return '${[
    for (final b in hash.take(4).toList().reversed)
      b.toRadixString(16).padLeft(2, '0')
  ].join()}.0';
}
