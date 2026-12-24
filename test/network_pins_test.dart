/// The script that updates the pins of the network benchmark's app.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import '../benchmark/network_pins.dart';

/// Made with openssl, which also gave the expected key hashes.
const ec = '''
-----BEGIN CERTIFICATE-----
MIIBYzCCAQigAwIBAgIUWwSxbyzHmJvsOuZH6qP9lKKg5d4wCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wIBcNMjYxMjI0MTUyODE2WhgPMjEyNjEx
MzAxNTI4MTZaMBYxFDASBgNVBAMMC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEHCW+k9bWNNtlLfVTTW3wG9hTvo/kmgtRnB2HloiPURiiULVf
PMbyIWkt2updoFS3ZmLwouKFHxo9F2EhLXJQb6MyMDAwHQYDVR0OBBYEFNd2f8ML
SLNEiRnrKhaBxEczyO21MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAw
RgIhAPXP/M4Xi/F9TtaQGo0UPwlICz+p59tGVOpb5keX4hdXAiEAkt5RsNEWc8Jr
veB86m53K7jd1pFXCkJuvKZJJouYgIo=
-----END CERTIFICATE-----
''';

/// RSA, and without the optional version field.
const rsaV1 = '''
-----BEGIN CERTIFICATE-----
MIICmDCCAYACCQDCJIdmtT7jGTANBgkqhkiG9w0BAQsFADANMQswCQYDVQQDDAJ2
MTAgFw0yNjEyMjQxNTI4MzVaGA8yMTI2MTEzMDE1MjgzNVowDTELMAkGA1UEAwwC
djEwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDAhLt824eZ+mZP1TF2
LPhK4KG+yvFBCAFdlrnuohX+T0ZaPqjZLUcXUrq+uUS0YuxK45N+lKzg01mfpINb
R/yDQdWqoA2+7it6t+VTveML9/TrrGFWZtnapHVF8GtVzeyq4DzILfCm+ORVbRHL
aksyHoGof4M7/zUyCDkAa6rRP5Ej+z5gBTzEpPKW/ySkA0S+pM9UJCCK+kzGWE8u
eTvb4jskqYgR2ST61RGby8wAQkpYJ+TVA4DsEqoV3MyT2V4m1x7x0naYpITMbUj2
HueFCmC151R6TogklvJWPo0RrBtrdz4JgGd7Wu4ziOI+UHYXhGlOCMsfCljXC6vu
YAPdAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAJKKiRkprG4Z3VfWqYQwRsWV3LaG
HRb4Jqnq+VRMG0Vd3TOQXKLJtszXgi+4qVgYGCVYbOaTd8B5C4mk5i1q0AbplwFo
iixSiUN4vjg0z3UidLr8aGr/ngQayofiRt8y0IkqBL32FtAwujn3nd6TRi5hA6Ok
MHWYqq+H4Ysf47nmFLAsgfl+1xHZ7sthweJ87YClM+tDdy6LpkovoROeh7d/N5s7
EOy9JeychYnsP5ozNuyzUbEU2jJBvQsEd0ymYi9KKKhDCIWqFZUok6fABytVOoeT
IwSLSqjLl/yeq/OYyf+Q1CytePe7ip3A/L8dkg5eeje29ZJNMYr0tExQ4+0=
-----END CERTIFICATE-----
''';

class Certificate implements X509Certificate {
  Certificate(this.pem);

  @override
  final String pem;

  @override
  Uint8List get der => base64
      .decode(pem.split('\n').where((l) => !l.startsWith('-----')).join());

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  test('the public key hash is the one openssl gives', () {
    expect(pinsOf(Certificate(ec))['publicKey'],
        '4Wn0lbM6kegassagJrVH4fwydXgkCzbNkQ0H3pemAmc=');
    expect(pinsOf(Certificate(rsaV1))['publicKey'],
        'rg8mMyGfF9rkzrNdxxd7WlHcm9/BaItQ/NnJxAlhOIs=');
  });

  group('updatePins', () {
    late File file;
    setUp(() {
      final dir = Directory.systemTemp.createTempSync('aegis_');
      addTearDown(() => dir.deleteSync(recursive: true));
      file = File(p.join(dir.path, 'pins.json'))
        ..writeAsStringSync('{"a.example.com": {}, "b.example.com": {}}');
    });

    test('writes the hosts whose certificate changed, once', () async {
      Future<X509Certificate> first(String host) async => Certificate(ec);
      Future<X509Certificate> renewed(String host) async =>
          Certificate(host == 'b.example.com' ? rsaV1 : ec);

      expect(await updatePins(file, fetch: first),
          ['a.example.com', 'b.example.com']);
      expect(await updatePins(file, fetch: first), isEmpty);
      expect(await updatePins(file, fetch: renewed), ['b.example.com']);
      final pins = jsonDecode(file.readAsStringSync()) as Map;
      expect(pins['a.example.com'], pinsOf(Certificate(ec)));
      expect(pins['b.example.com'], pinsOf(Certificate(rsaV1)));
    });

    test('leaves the file alone when a host does not answer', () async {
      final before = file.readAsStringSync();
      await expectLater(
          updatePins(file,
              fetch: (host) async => host == 'a.example.com'
                  ? Certificate(ec)
                  : throw const SocketException('no answer')),
          throwsA(isA<SocketException>()));
      expect(file.readAsStringSync(), before);
    });
  });
}
