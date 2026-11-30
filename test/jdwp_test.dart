import 'dart:async';
import 'dart:io';

import 'package:aegis/src/probe/jdwp.dart';
import 'package:test/test.dart';

/// A local stand-in for a forwarded VM that answers each connection with
/// [reply] and then closes it, or keeps it open when [keepOpen].
Future<ServerSocket> vm(List<int> reply, {bool keepOpen = false}) async {
  final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((socket) {
    socket.listen((_) {}, onError: (_) {});
    socket.add(reply);
    if (!keepOpen) socket.close();
  });
  return server;
}

void main() {
  test('a connection closed with no reply is a refused handshake', () async {
    final server = await vm(const []);
    addTearDown(server.close);
    await expectLater(
        JdwpSession.connect(server.port), throwsA(isA<JdwpHandshakeRefused>()));
  });

  test('a connection closed mid-handshake is an ordinary socket error',
      () async {
    final server = await vm('JDWP'.codeUnits);
    addTearDown(server.close);
    await expectLater(
        JdwpSession.connect(server.port),
        throwsA(
            allOf(isA<SocketException>(), isNot(isA<JdwpHandshakeRefused>()))));
  });

  test('a handshake and a version reply open a session', () async {
    final server = await vm([
      ...'JDWP-Handshake'.codeUnits,
      // Reply packet: length 11, id 1, flags 0x80, error code 0.
      0, 0, 0, 11, 0, 0, 0, 1, 0x80, 0, 0,
    ], keepOpen: true);
    addTearDown(server.close);
    final session = await JdwpSession.connect(server.port);
    await session.close();
  });
}
