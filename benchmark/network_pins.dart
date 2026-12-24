/// Updates the pins of the network benchmark's app: reads the certificate each
/// host in network_app/assets/pins.json has now, and writes it back there.
/// Nothing else in the app changes with the certificates.
///
///     dart run benchmark/network_pins.dart
///
/// benchmark/network.dart does this before every run.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:path/path.dart' as p;

final pinsFile = File(p.join(p.dirname(p.fromUri(Platform.script)),
    'network_app', 'assets', 'pins.json'));

Future<void> main() async {
  final changed = await updatePins(pinsFile);
  stdout.writeln(changed.isEmpty
      ? 'The pins are up to date.'
      : 'New pins for ${changed.join(', ')}.');
}

/// Returns the hosts whose certificate changed. The file is written only when
/// there are any, and only after every host answered.
Future<List<String>> updatePins(File file,
    {Future<X509Certificate> Function(String host) fetch =
        fetchCertificate}) async {
  final old = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
  final hosts = old.keys.toList();
  final certificates = await Future.wait(hosts.map(fetch));
  final pins = {
    for (final (i, host) in hosts.indexed) host: pinsOf(certificates[i])
  };
  final changed = [
    for (final host in hosts)
      if (jsonEncode(old[host]) != jsonEncode(pins[host])) host
  ];
  if (changed.isNotEmpty) {
    file.writeAsStringSync(
        '${const JsonEncoder.withIndent('  ').convert(pins)}\n');
  }
  return changed;
}

/// The certificate [host] has now. The connection is refused unless this
/// computer trusts it, so a proxy's certificate is not saved as a pin.
Future<X509Certificate> fetchCertificate(String host) async {
  final socket = await SecureSocket.connect(host, 443,
      timeout: const Duration(seconds: 20));
  try {
    return socket.peerCertificate!;
  } finally {
    socket.destroy();
  }
}

/// The same certificate in the three forms the app's pinning methods take.
Map<String, String> pinsOf(X509Certificate certificate) => {
      'sha256': '${sha256.convert(certificate.der)}',
      'publicKey':
          base64.encode(sha256.convert(publicKeyInfo(certificate.der)).bytes),
      'certificate': certificate.pem,
    };

/// The DER of the certificate's SubjectPublicKeyInfo, which `pin-set` and
/// OkHttp hash.
Uint8List publicKeyInfo(Uint8List der) {
  // The tag's offset, where its content starts, and where it ends.
  (int, int, int) element(int at) {
    var length = der[at + 1], start = at + 2;
    if (length >= 0x80) {
      final bytes = length & 0x7f;
      length = 0;
      for (var i = 0; i < bytes; i++) {
        length = length << 8 | der[start++];
      }
    }
    return (at, start, start + length);
  }

  final certificate = element(0);
  final body = element(certificate.$2);
  var field = element(body.$2);
  // An optional version, then: serial, algorithm, issuer, validity, subject,
  // public key.
  if (der[field.$1] == 0xa0) field = element(field.$3);
  for (var i = 0; i < 5; i++) {
    field = element(field.$3);
  }
  return Uint8List.sublistView(der, field.$1, field.$3);
}
