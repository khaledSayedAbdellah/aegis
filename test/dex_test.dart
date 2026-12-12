import 'dart:io';
import 'dart:typed_data';

import 'package:aegis/src/binary/dex.dart';
import 'package:test/test.dart';

import 'support/dex_fixture.dart';

const rootPaths = ['/system/xbin/su', 'com.topjohnwu.magisk'];
const sentryRootChecker = 'io.sentry.android.core.internal.util.RootChecker';

Set<String> labels(String text) => {
      if (RegExp(r'/su\b|magisk|test-keys').hasMatch(text)) 'root',
      if (text.contains('isDebuggerConnected')) 'debugger',
      if (text.contains('frida')) 'hooking',
    };

void main() {
  group('DEX reader', () {
    test('finds the class that loads a string or calls a method', () {
      final usage = readDexUsage(
          dexFile({
            'com.acme.Guard': [...rootPaths, 'call:isDebuggerConnected'],
            'com.acme.Other': ['hello', 'call:toString'],
          }, referenced: [
            'io.sentry.android.core.SentryInitProvider'
          ]),
          labels);
      expect(usage.complete, isTrue);
      expect(usage.classes, {
        'com.acme.Guard',
        'com.acme.Other',
        'io.sentry.android.core.SentryInitProvider'
      });
      expect(usage.users, {
        'com.acme.Guard': {'root', 'debugger'}
      });
    });

    test('reads a file compiled by d8', () {
      // Java compiled with javac and d8 --release: com.acme.Guard has root
      // paths, Debug.isDebuggerConnected() and "frida-server" among packed
      // and sparse switches and an array literal; a class named like
      // Sentry's RootChecker tests "test-keys".
      final usage = readDexUsage(
          File('test/fixtures/dex/d8.dex').readAsBytesSync(), labels);
      expect(usage.complete, isTrue);
      expect(usage.users, {
        'com.acme.Guard': {'root', 'debugger', 'hooking'},
        sentryRootChecker: {'root'},
      });
    });

    test('a truncated file is reported as incomplete, not as empty', () {
      final bytes = dexFile({
        'com.acme.Guard': rootPaths,
      });
      final cut = Uint8List.sublistView(bytes, 0, bytes.length - 24);
      expect(readDexUsage(cut, labels).complete, isFalse);
      expect(readDexUsage(Uint8List(8), labels).complete, isFalse);
    });
  });
}
