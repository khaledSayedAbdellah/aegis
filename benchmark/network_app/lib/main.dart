import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:http_certificate_pinning/http_certificate_pinning.dart';

/// Calls each host with a different kind of TLS setup. What aegis should say
/// about each is in benchmark/network.dart; the pins are in assets/pins.json,
/// which benchmark/network_pins.dart updates. MainActivity.kt has the native
/// ones.
Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const ColoredBox(color: Color(0xFF1E88E5)));
  final pins =
      jsonDecode(await rootBundle.loadString('assets/pins.json')) as Map;

  get('example.com', HttpClient());

  get('www.example.com',
      HttpClient()..badCertificateCallback = (c, h, p) => true);

  // Looks like pinning, but the callback only runs for a certificate the
  // device already refused, so one it trusts is never compared.
  get(
      'example.net',
      HttpClient()
        ..badCertificateCallback =
            (c, h, p) => c.pem == pins['www.example.net']['certificate']);

  get(
      'www.example.net',
      HttpClient(
          context: SecurityContext(withTrustedRoots: false)
            ..setTrustedCertificatesBytes(
                utf8.encode(pins['www.example.net']['certificate']))));

  // Pinned in the platform's own config, like www.example.org. Dart leaves the
  // check to iOS, which follows it; on Android Dart checks itself, and doesn't.
  get('example.org', HttpClient());

  try {
    await HttpCertificatePinning.check(
        serverURL: 'https://www.iana.org/',
        headerHttp: {},
        sha: SHA.SHA256,
        allowedSHAFingerprints: [pins['www.iana.org']['sha256']],
        timeout: 20);
    await get('www.iana.org', HttpClient());
  } catch (e) {
    report('www.iana.org', 'FAIL $e');
  }
}

/// benchmark/network.dart reads the OK lines, to check the app works before
/// any certificate is swapped.
Future<void> get(String host, HttpClient client) async {
  try {
    final request = await client.getUrl(Uri.https(host, '/'));
    final response = await request.close();
    await response.drain<void>();
    report(host, 'OK');
  } catch (e) {
    report(host, 'FAIL $e');
  }
}

void report(String host, String result) {
  debugPrint('NETBENCH $host $result');
  // `simctl launch --console` shows this one only.
  if (Platform.isIOS) stderr.writeln('NETBENCH $host $result');
}
