import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:aegis/src/reporters/client.dart';
import 'package:aegis/src/reporters/pdf.dart' show findPdfBrowser;
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import 'pdf_test.dart' show aegisBin, today;

/// The report for a client or a reviewer: `client_report: true` in
/// aegis.yaml writes it with every audit, next to the other reports.
Future<AuditReport> audit(Map<String, String> files,
    {String aegisYaml = 'profile: l2+r\n'}) async {
  final dir = Directory.systemTemp.createTempSync('aegis_client_');
  addTearDown(() => dir.deleteSync(recursive: true));
  ({
    'pubspec.yaml': 'name: shop\ndependencies:\n  flutter:\n    sdk: flutter\n',
    'aegis.yaml': aegisYaml,
    ...files,
  }).forEach((path, content) {
    File(p.join(dir.path, path))
      ..parent.createSync(recursive: true)
      ..writeAsStringSync(content);
  });
  return runAudit(dir.path,
      config: AegisConfig.load(dir.path),
      offline: true,
      today: DateTime(2026, 12, 15));
}

const _manifest =
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
    '<application android:allowBackup="true"/>\n</manifest>\n';

/// Two open problems with a secret in one, an exception with a reason and
/// an end date, one hidden without a reason, one rule turned off.
Future<AuditReport> sample() => audit({
      'lib/main.dart': "const apiSecret = 'q8Zr3vK1sBn7Lp2x';\n"
          "const u = 'http://intranet.corp/a';\n"
          "void f(String token) {\n"
          "  print('token=\$token'); "
          '// aegis:ignore AEG-D08 until:2027-03-01 reason:"logs are off in release"\n'
          "  print('token=\$token'); // aegis:ignore AEG-D08\n"
          '}\n',
      'android/app/src/main/AndroidManifest.xml': _manifest,
    }, aegisYaml: 'profile: l2+r\nrules:\n  AEG-D07: false\n');

void main() {
  group('the setting', () {
    test('is off unless set to true', () {
      expect(AegisConfig.parse('profile: l1\n').clientReport, isFalse);
      expect(AegisConfig.parse('client_report: true\n').clientReport, isTrue);
      expect(AegisConfig.parse('client_report: false\n').clientReport, isFalse);
      expect(
          AegisConfig.parse('client_report: true\n')
              .copyWith(lang: 'ar', clearFailOn: true)
              .clientReport,
          isTrue);
    });

    test('anything but true or false is an error', () {
      for (final value in ['yes', '1', 'on', '"true"']) {
        expect(
            () => AegisConfig.parse('client_report: $value\n'),
            throwsA(isA<FormatException>().having(
                (e) => e.message, 'message', contains('true or false'))),
            reason: value);
      }
    });
  });

  group('the report', () {
    late AuditReport r;
    setUpAll(() async => r = await sample());

    test('says it is not a certificate, and what the audit covered', () {
      final html = renderClientReport(r);
      expect(html, contains('<html lang="en" dir="ltr">'));
      expect(html, contains('This is not a security certificate.'));
      expect(html, contains('shop'));
      expect(html, contains('L2+R'));
      expect(html, contains('>${r.score.value}</b>'));
      expect(html, contains('MASVS-STORAGE-1'));
      expect(html, contains('Problems found'));
    });

    test('lists every open problem with its places, without code', () {
      final html = renderClientReport(r);
      for (final res in r.failed) {
        expect(html, contains(res.meta.title.en), reason: res.meta.id);
        expect(html, contains(res.meta.id));
      }
      expect(html, contains('lib/main.dart:1'));
      expect(html, contains('android/app/src/main/AndroidManifest.xml'));
      // No snippets: they are code, and code can hold secrets.
      expect(html, isNot(contains('q8Zr3vK1sBn7Lp2x')));
      expect(html, isNot(contains('[redacted')));
      expect(html, isNot(contains('<pre')));
    });

    test('lists accepted exceptions with their reason and end date', () {
      final html = renderClientReport(r);
      expect(html, contains('Accepted exceptions (1)'));
      expect(html, contains('logs are off in release'));
      expect(html, contains('2027-03-01'));
      // The comment without a reason or date is counted, not hidden.
      expect(html,
          contains('exclude: settings that give no reason or end date: 1.'));
      expect(html, contains('<th>Reason</th>'));
      expect(
          html,
          contains(
              'Checks turned off in aegis.yaml: <code class="id">AEG-D07</code>.'));
    });

    test('says what was not checked', () {
      final html = renderClientReport(r);
      expect(html, contains('What was not checked'));
      for (final m in r.manual) {
        expect(html, contains(m.text.en), reason: m.id);
      }
      final uncovered = [
        for (final c in r.coverage.controls)
          if (c.status.name == 'notCovered') c.control.id
      ];
      if (uncovered.isNotEmpty) {
        expect(html, contains(uncovered.first));
      }
    });

    test('in Arabic, right to left, code and ids left to right', () {
      final html = renderClientReport(r, lang: 'ar');
      expect(html, contains('<html lang="ar" dir="rtl">'));
      expect(html, contains('ده مش شهادة أمان.'));
      expect(html, contains('المشاكل المفتوحة'));
      expect(html, contains('logs are off in release'));
      expect(html, contains('direction:ltr;unicode-bidi:isolate'));
      expect(html, isNot(contains('This is not a security certificate.')));
    });

    test('text from the project cannot add HTML', () async {
      final x = await audit({
        'lib/main.dart': 'void f(String token) {\n'
            "  print('token=\$token'); "
            '// aegis:ignore AEG-D08 reason:"<script>alert(1)</script>"\n}\n',
      });
      final html = renderClientReport(x);
      expect(html, isNot(contains('<script>alert(1)')));
      expect(html, contains('&lt;script&gt;alert(1)'));
      expect(html, isNot(contains('<script')));
    });

    test('a clean app says so', () async {
      final x = await audit({'lib/main.dart': 'void main() {}\n'},
          aegisYaml: 'profile: l1\n');
      final html = renderClientReport(x);
      expect(html, contains('No open problems were found'));
      expect(html, contains('Accepted exceptions (0)'));
      expect(html, isNot(contains('give no reason or end date')));
    });
  });

  group('aegis writes it', () {
    Directory project({bool? clientReport}) {
      final dir = Directory.systemTemp.createTempSync('aegis_client_cli_');
      addTearDown(() => dir.deleteSync(recursive: true));
      File(p.join(dir.path, 'pubspec.yaml')).writeAsStringSync(
          'name: shop\ndependencies:\n  flutter:\n    sdk: flutter\n');
      File(p.join(dir.path, 'lib', 'main.dart'))
        ..parent.createSync(recursive: true)
        ..writeAsStringSync('void main() {}\n');
      File(p.join(dir.path, 'aegis.yaml')).writeAsStringSync(
          'profile: l2+r\n${clientReport == null ? '' : 'client_report: $clientReport\n'}');
      return dir;
    }

    Future<ProcessResult> aegis(List<String> args,
            {Map<String, String> env = const {}}) =>
        Process.run(Platform.resolvedExecutable, [
          aegisBin,
          ...args
        ], environment: {
          'LANG': 'en_US.UTF-8',
          'LC_ALL': 'en_US.UTF-8',
          ...env
        });

    List<String> files(Directory dir) => [
          for (final f in dir.listSync())
            if (f is File) p.basename(f.path)
        ]..sort();

    for (final setting in [null, false]) {
      test('not without client_report: true ($setting)', () async {
        final dir = project(clientReport: setting);
        final out = Directory(p.join(dir.path, 'out'));
        final r = await aegis([
          dir.path,
          '--offline',
          '--no-pub-get',
          '-f',
          'json,html',
          '-o',
          p.join(out.path, 'report')
        ]);
        expect(r.exitCode, 0, reason: '${r.stdout}${r.stderr}');
        expect(files(out), ['report.html', 'report.json']);
        expect('${r.stdout}${r.stderr}', isNot(contains('client report')));
        expect(r.stdout, isNot(contains('client-code')));
      });
    }

    test('without a browser it is HTML, and aegis says why', () async {
      final dir = project(clientReport: true);
      final out = Directory(p.join(dir.path, 'out'));
      final r = await aegis([
        dir.path,
        '--offline',
        '--no-pub-get',
        '-f',
        'json',
        '-o',
        p.join(out.path, 'report')
      ], env: {
        'AEGIS_BROWSER': p.join(dir.path, 'no-such-browser')
      });
      expect(r.exitCode, 0, reason: '${r.stdout}${r.stderr}');
      final html = File(p.join(out.path, 'client-code-L2+R-${today()}.html'));
      expect(files(out), ['client-code-L2+R-${today()}.html', 'report.json']);
      expect(r.stdout, contains('Report: ${html.path}'));
      expect(r.stderr, contains('client report written as HTML'));
      expect(html.readAsStringSync(), contains('Security audit summary'));
    });

    test('in the language of the reports', () async {
      final dir = project(clientReport: true);
      final out = Directory(p.join(dir.path, 'out'));
      await aegis([
        dir.path,
        '--offline',
        '--no-pub-get',
        '-l',
        'ar',
        '-f',
        'json',
        '-o',
        p.join(out.path, 'report')
      ], env: {
        'AEGIS_BROWSER': p.join(dir.path, 'no-such-browser')
      });
      final html = File(p.join(out.path, 'client-code-L2+R-${today()}.html'));
      expect(html.readAsStringSync(), contains('ملخص الفحص الأمني'));
    });

    final browser = findPdfBrowser();
    test('with a browser it is a PDF, also from aegis run', () async {
      final dir = project(clientReport: true);
      final r = await aegis([
        'run',
        dir.path,
        '--mode',
        'code',
        '--offline',
        '--no-open',
        '--no-pub-get',
        '-f',
        'console'
      ]);
      expect(r.exitCode, 0, reason: '${r.stdout}${r.stderr}');
      final pdf =
          File(p.join(dir.path, 'build', 'client-code-L2+R-${today()}.pdf'));
      expect(r.stdout, contains('Report: ${pdf.path}'));
      expect(pdf.readAsBytesSync().take(5), '%PDF-'.codeUnits);
      expect(
          File(p.join(dir.path, 'build', 'client-code-L2+R-${today()}.html'))
              .existsSync(),
          isFalse);
    },
        skip: browser == null ? 'no Chrome, Edge or Chromium installed' : false,
        timeout: const Timeout(Duration(minutes: 3)));
  });
}
