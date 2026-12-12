import 'dart:convert';
import 'dart:io';

import 'package:aegis/src/config.dart';
import 'package:aegis/src/model.dart';
import 'package:aegis/src/project.dart';
import 'package:aegis/src/rules/dependency_rules.dart';
import 'package:aegis/src/rules/package_hygiene_rules.dart';
import 'package:aegis/src/rules/rule.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

/// Every request goes to a local server, whatever its host.
class _ToLocal extends HttpOverrides {
  _ToLocal(this.port);
  final int port;

  @override
  HttpClient createHttpClient(SecurityContext? context) =>
      super.createHttpClient(context)
        ..connectionFactory = (url, proxyHost, proxyPort) =>
            Socket.startConnect(InternetAddress.loopbackIPv4, port);
}

/// Runs [rule] on a project with [files] and returns its result, the
/// project and everything that was sent.
Future<({RuleCheck check, Project project, List<String> sent})> run(
    Rule rule, Map<String, String> files) async {
  final dir = Directory.systemTemp.createTempSync('aegis_private_');
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final sent = <String>[];
  server.listen((request) async {
    final body = await utf8.decoder.bind(request).join();
    final response = request.response..headers.contentType = ContentType.json;
    if (body.isEmpty) {
      sent.add(request.uri.path);
      response.write('{}');
    } else {
      final queries = (jsonDecode(body) as Map)['queries'] as List;
      for (final q in queries.cast<Map<String, Object?>>()) {
        final package = q['package'] as Map;
        sent.add('${package['ecosystem']} ${package['name']} ${q['version']}');
      }
      response.write(jsonEncode({
        'results': [for (final _ in queries) <String, Object?>{}]
      }));
    }
    await response.close();
  });
  try {
    for (final MapEntry(:key, :value) in files.entries) {
      File(p.join(dir.path, key))
        ..parent.createSync(recursive: true)
        ..writeAsStringSync(value);
    }
    final project = Project.load(dir.path);
    final check = await HttpOverrides.runWithHttpOverrides(
        () async => rule.check(project, ProfileSet.standard),
        _ToLocal(server.port));
    return (check: check, project: project, sent: sent..sort());
  } finally {
    await server.close(force: true);
    dir.deleteSync(recursive: true);
  }
}

String hosted(String name, String url) => '''
  $name:
    dependency: "direct main"
    description: {name: $name, url: "$url"}
    source: hosted
    version: "1.2.0"
''';

void main() {
  final pub = {
    'pubspec.yaml': '''
name: demo
dependencies:
  http: ^1.0.0
  acme_payments: {hosted: "https://pub.acme.example", version: ^1.0.0}
''',
    'lib/main.dart': 'void main() {}\n',
    'pubspec.lock': 'packages:\n'
        '${hosted('http', 'https://pub.dev')}'
        '${hosted('mirrored', 'https://pub.flutter-io.cn/')}'
        '${hosted('acme_payments', 'https://pub.acme.example')}',
  };

  test('AEG-C01 sends only public Dart packages, and says so', () async {
    final r = await run(const VulnerableDependencyRule(), pub);
    expect(r.sent, ['Pub http 1.2.0', 'Pub mirrored 1.2.0']);
    expect(r.check.isIncomplete, isFalse);
    expect(r.check.applicable, isTrue);
    final note = r.project.securityEvidence.single;
    expect(
        note.detail.en, contains('vulnerabilities: 1, from pub.acme.example.'));
    expect(note.detail.en, isNot(contains('acme_payments')));
  });

  test('AEG-C03 asks pub.dev only about public packages', () async {
    final r = await run(const PackageHygieneRule(), pub);
    expect(r.sent, ['/api/packages/http']);
    // Without a lock file pubspec.yaml names the server.
    final unlocked =
        await run(const PackageHygieneRule(), {...pub}..remove('pubspec.lock'));
    expect(unlocked.sent, ['/api/packages/http']);
  });

  test('package_mirrors: a company proxy of pub.dev is looked up', () async {
    final r = await run(const VulnerableDependencyRule(), {
      ...pub,
      'aegis.yaml': 'package_mirrors: ["https://pub.acme.example/pub/"]\n'
          'private_packages: [acme_*]\n',
      'pubspec.lock': 'packages:\n'
          '${hosted('http', 'https://pub.acme.example')}'
          '${hosted('acme_payments', 'https://pub.acme.example')}',
    });
    expect(r.sent, ['Pub http 1.2.0']);
    expect(r.project.securityEvidence.single.detail.en,
        contains('private_packages'));
  });

  test('only private packages: nothing is sent and nothing passes', () async {
    final r = await run(const VulnerableDependencyRule(), {
      ...pub,
      'pubspec.lock':
          'packages:\n${hosted('acme_payments', 'https://pub.acme.example')}',
    });
    expect(r.sent, isEmpty);
    expect(r.check.isEvidenceOnly, isTrue);
  });

  test('npm, Maven and Swift: private ones stay here', () async {
    final r = await run(const VulnerableDependencyRule(), {
      'pubspec.yaml': 'name: demo\n',
      'lib/main.dart': 'void main() {}\n',
      'aegis.yaml': 'private_packages: [com.acme.*]\n',
      'package-lock.json': jsonEncode({
        'packages': {
          'node_modules/axios': {
            'version': '0.21.0',
            'resolved': 'https://registry.npmjs.org/axios/-/axios-0.21.0.tgz'
          },
          'node_modules/unknown': {'version': '1.0.0'},
          'node_modules/@acme/ui': {
            'version': '1.0.0',
            'resolved': 'https://npm.acme.example/@acme/ui/-/ui-1.0.0.tgz'
          },
          'node_modules/forked': {
            'version': '1.0.0',
            'resolved': 'git+ssh://git@github.com/acme/forked.git#abc'
          },
          'node_modules/packed': {
            'version': '1.0.0',
            'resolved': 'file:vendor/packed-1.0.0.tgz'
          },
        }
      }),
      'web/.yarnrc.yml': 'npmScopes:\n'
          '  corp:\n    npmRegistryServer: "https://npm.corp.example"\n',
      'web/yarn.lock': '''
"@corp/design@npm:^2.0.0":
  version: 2.0.0
  resolution: "@corp/design@npm:2.0.0"

"@gh/tool@npm:^1.0.0":
  version: 1.0.0
  resolution: "@gh/tool@npm:1.0.0::__archiveUrl=https%3A%2F%2Fnpm.pkg.github.com%2Fdownload%2Ftool"

"left-pad@npm:^1.0.0":
  version: 1.3.0
  resolution: "left-pad@npm:1.3.0"

"web@workspace:.":
  version: 0.0.0-use.local
  resolution: "web@workspace:."
''',
      'android/app/build.gradle': '''
dependencies {
    implementation "com.acme:core:1.0.0"
    implementation "com.acme.pay:sdk:1.0.0"
    implementation "com.acmecorp:other:1.0.0"
}
''',
      'ios/Package.resolved': jsonEncode({
        'version': 2,
        'pins': [
          for (final url in [
            'https://github.com/apple/swift-nio.git',
            'https://git.acme.example/ios/secret.git'
          ])
            {
              'location': url,
              'state': {'version': '2.0.0'}
            }
        ]
      }),
    });
    expect(r.sent, [
      'Maven com.acmecorp:other 1.0.0',
      'SwiftURL github.com/apple/swift-nio 2.0.0',
      'npm axios 0.21.0',
      'npm left-pad 1.3.0',
      'npm unknown 1.0.0',
    ]);
    final [byHost, listed] = r.project.securityEvidence;
    expect(listed.data['privatePackages'], 2);
    final data = byHost.data;
    expect(data['privatePackages'], 6);
    expect(data['hosts'], [
      'git.acme.example',
      'github.com',
      'local file',
      'npm.acme.example',
      'npm.corp.example',
      'npm.pkg.github.com',
    ]);
  });

  test('private_packages patterns', () {
    bool private(String pattern, String name) =>
        AegisConfig(privatePackages: [pattern]).isPrivatePackage(name);
    expect(private('acme_*', 'acme_pay'), isTrue);
    expect(private('acme_*', 'my_acme_pay'), isFalse);
    expect(private('@acme/*', '@acme/ui'), isTrue);
    expect(private('@acme/*', '@acme-public/ui'), isFalse);
    expect(private('com.acme', 'com.acme:core'), isTrue);
    expect(private('com.acme', 'com.acme.pay:sdk'), isFalse);
    expect(private('com.acme.*', 'com.acme:core'), isTrue);
    expect(private('com.acme.*', 'com.acme.pay:sdk'), isTrue);
    expect(private('com.acme.*', 'com.acmecorp:core'), isFalse);
    expect(private('com.acme:core', 'com.acme:other'), isFalse);
    expect(private('', 'http'), isFalse);
  });
}
