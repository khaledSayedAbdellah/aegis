@TestOn('!windows')
library;

import 'dart:io';

import 'package:aegis/src/reporters/pdf.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

/// Chrome refuses to start as root without `--no-sandbox`, which is how CI
/// containers (GitLab, Bitbucket, Docker) usually run.
void main() {
  test('--no-sandbox only when asked', () {
    expect(pdfBrowserArguments('a.html', 'a.pdf', 'profile'),
        isNot(contains('--no-sandbox')));
    expect(pdfBrowserArguments('a.html', 'a.pdf', 'profile', noSandbox: true),
        contains('--no-sandbox'));
  });

  test('root is read from the Uid line of /proc/self/status', () {
    const root = 'Name:\tdart\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n';
    const user = 'Name:\tdart\nUid:\t1000\t1000\t1000\t1000\n';
    expect(rootFromProcStatus(root), isTrue);
    expect(rootFromProcStatus(user), isFalse);
    expect(rootFromProcStatus('Name:\tdart\n'), isFalse);
    expect(rootFromProcStatus(''), isFalse);
  });

  group('a browser that refuses to run as root without --no-sandbox', () {
    late String browser;
    setUp(() {
      final dir = Directory.systemTemp.createTempSync('aegis_fake_chrome_');
      addTearDown(() => dir.deleteSync(recursive: true));
      browser = p.join(dir.path, 'chrome');
      // Prints like Chrome as root, or writes the file --print-to-pdf names.
      File(browser).writeAsStringSync(r'''#!/bin/sh
case " $* " in
  *" --no-sandbox "*) ;;
  *) echo "Running as root without --no-sandbox is not supported." >&2; exit 1 ;;
esac
for a in "$@"; do
  case "$a" in --print-to-pdf=*) printf '%s' '%PDF-1.4' > "${a#--print-to-pdf=}" ;; esac
done
''');
      Process.runSync('chmod', ['+x', browser]);
    });

    test('as root, the PDF is written', () async {
      final out = p.join(Directory.systemTemp.path,
          'aegis_root_${DateTime.now().microsecondsSinceEpoch}.pdf');
      addTearDown(() {
        if (File(out).existsSync()) File(out).deleteSync();
      });
      expect(
          await writePdfReport('<p>x</p>', out, browser, asRoot: true), isNull);
      expect(File(out).existsSync(), isTrue);
    });

    test('as another user, the sandbox stays on', () async {
      final out = p.join(Directory.systemTemp.path,
          'aegis_user_${DateTime.now().microsecondsSinceEpoch}.pdf');
      expect(await writePdfReport('<p>x</p>', out, browser, asRoot: false),
          contains('--no-sandbox is not supported'));
    });
  });
}
