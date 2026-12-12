import 'package:aegis/aegis.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

void main() {
  group('apk: / aab: in aegis.yaml', () {
    test('are read as written', () {
      final c = AegisConfig.parse('''
profile: l2+r
apk: build/app/outputs/apk/prod/release/app-prod-release.apk
aab: /abs/app.aab
''');
      expect(c.apk, 'build/app/outputs/apk/prod/release/app-prod-release.apk');
      expect(c.aab, '/abs/app.aab');
    });

    test('missing or empty → null', () {
      expect(AegisConfig.parse('profile: l1\n').apk, isNull);
      expect(AegisConfig.parse('apk: ""\n').apk, isNull);
    });

    test('template placeholders are unset, actual paths and IDs remain usable',
        () {
      final config = AegisConfig.parse('''
apk: <path-to-file>
baseline: <path-to-file>
ios_control_device: <stock-device-udid>
ios_simulator: " <simulator-udid> "
ios_simulator_flavor: <flavor>
probe_cert_sha256: <sha256-fingerprint>
ios_simulator_app: build/ios/iphonesimulator/Runner.app
ios_simulator_target: lib/main_prod.dart
''');
      expect([
        config.apk,
        config.baseline,
        config.iosControlDevice,
        config.iosSimulator,
        config.iosSimulatorFlavor,
        config.probeCertSha256
      ], everyElement(isNull));
      expect(config.iosSimulatorApp, 'build/ios/iphonesimulator/Runner.app');
      expect(config.iosSimulatorTarget, 'lib/main_prod.dart');
      expect(AegisConfig.parse('apk: dist/<release>/app.apk').apk,
          'dist/<release>/app.apk');
    });

    test('resolve makes a relative path absolute against the project', () {
      expect(AegisConfig.resolve('/proj', 'build/a.apk'),
          p.normalize('/proj/build/a.apk'));
      expect(AegisConfig.resolve('/proj', '/abs/a.apk'),
          p.normalize('/abs/a.apk'));
      expect(AegisConfig.resolve('/proj', null), isNull);
    });

    test('AAB probe settings survive CLI overrides of the audit profile', () {
      final c = AegisConfig.parse('''
probe_apk: dist/signed.apk
probe_cert_sha256: " AB:CD "
''').copyWith(profile: ProfileSet.tryParse('l2+r'));
      expect(c.probeApk, 'dist/signed.apk');
      expect(c.probeCertSha256, 'AB:CD');
    });

    test('survive copyWith (e.g. a --profile override)', () {
      final c = AegisConfig.parse('apk: a.apk\naab: b.aab\n')
          .copyWith(profile: ProfileSet.tryParse('l2+r'));
      expect(c.apk, 'a.apk');
      expect(c.aab, 'b.aab');
    });
  });

  test('keep_emulators is off unless set to true', () {
    expect(AegisConfig.parse('profile: l1\n').keepEmulators, isFalse);
    expect(AegisConfig.parse('keep_emulators: true\n').keepEmulators, isTrue);
    expect(AegisConfig.parse('keep_emulators: false\n').keepEmulators, isFalse);
    expect(
        AegisConfig.parse('keep_emulators: true\n')
            .copyWith(lang: 'ar')
            .keepEmulators,
        isTrue);
  });

  group('a wrong setting is an error, never ignored', () {
    void rejects(String yaml, String message) => expect(
        () => AegisConfig.parse(yaml),
        throwsA(isA<FormatException>()
            .having((e) => e.message, 'message', contains(message))),
        reason: yaml);

    test('values', () {
      rejects('fail_on: hihg', 'fail_on: "hihg" is not a severity');
      rejects('min_score: "90%"', 'min_score');
      rejects('min_score: 101', '0 to 100');
      rejects('lang: arabic', 'must be en or ar');
      rejects('scan_packages: "no"', 'must be true or false');
      rejects('rules: {AEG-D01: hihg}', 'AEG-D01: "hihg"');
      rejects('rules: [AEG-D01]', 'rules must be a map');
      rejects('exclude: {a: b}', 'exclude must be a list');
      rejects('private_packages: {a: b}', 'private_packages must be a list');
      rejects('package_mirrors: ["not a host"]', 'is not a host');
    });

    test('keys, with the one that was probably meant', () {
      rejects('fial_on: high', 'Did you mean "fail_on"?');
      rejects('min-score: 70', 'Did you mean "min_score"?');
      rejects('something_else: 1', 'unknown setting "something_else"');
    });

    test('valid spellings keep working', () {
      final c = AegisConfig.parse('''
fail_on: HIGH
min_score: "70"
exclude: lib/generated/**
rules: {aeg-d01: false, AEG-D02: off, AEG-D03: low, AEG-D04: true}
''');
      expect(c.failOn, Severity.high);
      expect(c.minScore, 70);
      expect(c.isExcluded('lib/generated/a.dart'), isTrue);
      expect(c.disabledRules, {'AEG-D01', 'AEG-D02'});
      expect(c.severityOverrides, {'AEG-D03': Severity.low});
      for (final off in ['none', 'off', 'false', 'null', '""']) {
        expect(AegisConfig.parse('fail_on: $off').failOn, isNull, reason: off);
      }
    });

    test('rasp: from before 2.0.0 is reported, not refused', () {
      final c = AegisConfig.parse('rasp: {packages: [x]}\nprofile: l2');
      expect(c.profile.toString(), 'L2');
      expect(c.copyWith(lang: 'ar').warnings.single, contains('"rasp"'));
    });
  });
}
