/// Rules about the app's protections: App Check, pinning, biometrics, screen
/// capture and obfuscation.
///
/// Runtime protection (RASP) is not judged here. There are many packages and
/// their names and APIs change, so neither the source nor the classes of the
/// built app can tell whether it works: only the resilience probe does
/// (AEG-R01..R08).
library;

import '../l10n/messages.g.dart';

import 'package:path/path.dart' as p;
import 'package:xml/xml.dart';

import '../dart_scanner.dart';
import '../model.dart';
import '../project.dart';
import '../security/firebase_usage.dart';
import '../util.dart';
import 'dart_rules.dart' show guardedByDebug;
import 'rule.dart';

const _all = {MasProfile.l1, MasProfile.l2, MasProfile.r};
const _r = {MasProfile.r};
const _l2 = {MasProfile.l2};
const _l2r = {MasProfile.l2, MasProfile.r};

/// Dart files that import [package].
List<DartFile> filesImporting(Project p, String package) =>
    p.dartFiles.where((f) => f.importsPackage(package)).toList();

class AppCheckMissingRule extends Rule {
  const AppCheckMissingRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-P05',
        title: Bilingual(En.protectionRulesFirebaseUsedWithoutAppCheck,
            Ar.protectionRulesFirebaseUsedWithoutAppCheck),
        description: Bilingual(
            En.protectionRulesWithoutAppCheckScriptsAndModifiedAppsCan,
            Ar.protectionRulesWithoutAppCheckScriptsAndModifiedAppsCan),
        fix: Bilingual(
            En.protectionRulesAddFirebaseAppCheckWithPlayIntegrityAndroidAndApp,
            Ar.protectionRulesAddFirebaseAppCheckWithPlayIntegrityAndroidAndApp),
        severity: Severity.medium,
        masvs: ['MASVS-RESILIENCE-2'],
        maswe: ['MASWE-0056', 'MASWE-0054'],
        cwe: 'CWE-346',
        profiles: _l2r,
      );

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    final firebase = firebaseUsage(project);
    if (firebase.services.isEmpty) {
      return firebase.any
          ? RuleCheck.notApplicableLocalized(
              En.protectionRulesNoAppCheckProtectedService,
              Ar.protectionRulesNoAppCheckProtectedService)
          : RuleCheck.notApplicable('Firebase not used');
    }
    if (firebase.appCheck != null) return RuleCheck([]);
    final services = [
      for (final key in firebase.services.keys) appCheckProtectedServices[key]!
    ].join(', ');
    return RuleCheck([
      inFile(firebase.services.values.first, null,
          En.protectionRulesAppCheckMissingFor(services: services),
          messageAr: Ar.protectionRulesAppCheckMissingFor(services: services))
    ]);
  }
}

class AppCheckDebugProviderRule extends Rule {
  const AppCheckDebugProviderRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-P06',
        title: Bilingual(En.protectionRulesAppCheckDebugProviderCanReachRelease,
            Ar.protectionRulesAppCheckDebugProviderCanReachRelease),
        description: Bilingual(
            En.protectionRulesTheDebugProviderSkipsDeviceAttestationIfIt,
            Ar.protectionRulesTheDebugProviderSkipsDeviceAttestationIfIt),
        fix: Bilingual(
            En.protectionRulesSelectTheProviderWithKdebugmodeEGAndroidproviderKdebugmode,
            Ar.protectionRulesSelectTheProviderWithKdebugmodeEGAndroidproviderKdebugmode),
        severity: Severity.high,
        masvs: ['MASVS-RESILIENCE-2'],
        maswe: ['MASWE-0056'],
        cwe: 'CWE-489',
        profiles: _all,
      );

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    if (!project.usesPackage('firebase_app_check')) {
      return RuleCheck.notApplicable('firebase_app_check not used');
    }
    final out = <Finding>[];
    for (final f in project.dartFiles) {
      for (var i = 0; i + 2 < f.tokens.length; i++) {
        final t = f.tokens[i];
        if (!t.isIdent) continue;
        final isEnumDebug =
            (t.text == 'AndroidProvider' || t.text == 'AppleProvider') &&
                f.tokens[i + 1].isPunct('.') &&
                f.tokens[i + 2].text == 'debug';
        final isClassDebug = (t.text == 'AndroidDebugProvider' ||
                t.text == 'AppleDebugProvider') &&
            f.tokens[i + 1].isPunct('(');
        if (!isEnumDebug && !isClassDebug) continue;
        final line = f.lineOfToken(i);
        final window = [
          for (var l = line - 2; l <= line + 2; l++) f.lineText(l)
        ].join(' ');
        if (RegExp(r'k(Debug|Release|Profile)Mode').hasMatch(window)) continue;
        if (guardedByDebug(f, i)) continue;
        out.add(at(
            f,
            i,
            En.protectionRulesIsUsedWithoutAKdebugmodeGuard(
                value1: t.text, value2: isEnumDebug ? '.debug' : '()'),
            messageAr: Ar.protectionRulesIsUsedWithoutAKdebugmodeGuard(
                value1: t.text, value2: isEnumDebug ? '.debug' : '()')));
      }
    }
    return RuleCheck(out);
  }
}

class PinningRule extends Rule {
  const PinningRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-P07',
        title: Bilingual(En.protectionRulesNoEffectiveCertificatePinning,
            Ar.protectionRulesNoEffectiveCertificatePinning),
        description: Bilingual(
            En.protectionRulesWithoutPinningAUserInstalledOrCompromisedCaLets,
            Ar.protectionRulesWithoutPinningAUserInstalledOrCompromisedCaLets),
        fix: Bilingual(
            En.protectionRulesPinYourApiHostsAPinSetInNetworkSecurityConfigXml,
            Ar.protectionRulesPinYourApiHostsAPinSetInNetworkSecurityConfigXml),
        severity: Severity.medium,
        masvs: ['MASVS-NETWORK-2'],
        maswe: ['MASWE-0028'],
        cwe: 'CWE-295',
        profiles: _l2,
      );

  static const _pinningPackages = [
    'http_certificate_pinning',
    'ssl_pinning_plugin',
    'certificate_pinning_httpclient',
    'dio_certificate_pinning',
    'flutter_ssl_pinning',
  ];
  static const _networkPackages = [
    'http',
    'dio',
    'chopper',
    'retrofit',
    'graphql',
    'graphql_flutter',
    'web_socket_channel',
    'grpc'
  ];

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    final usesNetwork = _networkPackages.any(project.dependsOn) ||
        project.dartFiles.any((f) => f.source.contains('HttpClient('));
    if (!usesNetwork) return RuleCheck.notApplicable('No HTTP client found');

    final out = <Finding>[];
    var evidence = false;
    final nsc = project.networkSecurityConfigXml;
    if (nsc != null) {
      final now = DateTime.now();
      final active = nsc.findAllElements('pin-set').where((s) {
        final exp = DateTime.tryParse(s.getAttribute('expiration') ?? '');
        return exp == null || exp.isAfter(now);
      });
      if (active.isNotEmpty) evidence = true;
    }
    final ats = project.infoPlistData?['NSAppTransportSecurity'];
    if (ats is Map && ats['NSPinnedDomains'] != null) evidence = true;
    if (_pinningPackages.any(project.usesPackage)) evidence = true;

    for (final f in project.dartFiles) {
      if (f.source.contains('CertPinShield')) evidence = true;
      for (final c in f.calls({'SecurityContext'})) {
        final args = f.args(c.open);
        // `SecurityContext({bool withTrustedRoots = false})`: left out, the
        // system roots are off. Only a literal `true` keeps them; a value
        // aegis can't read is given the benefit of the doubt.
        final roots = f.namedArg(args, 'withTrustedRoots');
        final rootsOn =
            roots != null && f.text(roots.start, roots.end).trim() == 'true';
        final loadsCert = f.source.contains('setTrustedCertificates');
        if (loadsCert && !rootsOn) {
          evidence = true;
        } else if (loadsCert && rootsOn) {
          out.add(at(f, c.nameIndex,
              En.protectionRulesSecuritycontextLoadsYourCertificateButKeepsTrustingSystem,
              messageAr: Ar
                  .protectionRulesSecuritycontextLoadsYourCertificateButKeepsTrustingSystem));
          evidence = true;
        }
      }
      for (var i = 0; i + 2 < f.tokens.length; i++) {
        final t = f.tokens[i];
        if (!t.isIdent ||
            !(t.text == 'badCertificateCallback' ||
                t.text == 'validateCertificate')) {
          continue;
        }
        final body = f.text(i, (i + 60).clamp(0, f.tokens.length - 1).toInt());
        if (RegExp(r'(sha256|sha1|fingerprint|\.der|pem)', caseSensitive: false)
            .hasMatch(body)) {
          evidence = true;
        }
      }
    }
    if (!evidence) {
      out.add(inFile(
          null, null, En.protectionRulesNoCertificatePinningFoundForAnAppThat,
          messageAr: Ar.protectionRulesNoCertificatePinningFoundForAnAppThat));
    }
    return RuleCheck(out);
  }
}

class LocalAuthRule extends Rule {
  const LocalAuthRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-P08',
        title: Bilingual(En.protectionRulesBiometricCheckIsOnlyABoolean,
            Ar.protectionRulesBiometricCheckIsOnlyABoolean),
        description: Bilingual(
            En.protectionRulesLocalAuthReturnsTrueFalseWithFridaThatResultIs,
            Ar.protectionRulesLocalAuthReturnsTrueFalseWithFridaThatResultIs),
        fix: Bilingual(
            En.protectionRulesBindBiometricsToAKeyUseBiometricStorageOr,
            Ar.protectionRulesBindBiometricsToAKeyUseBiometricStorageOr),
        severity: Severity.medium,
        masvs: ['MASVS-AUTH-2'],
        maswe: ['MASWE-0020', 'MASWE-0021'],
        cwe: 'CWE-287',
        profiles: _l2,
      );

  static const _cryptoBound = [
    'biometric_storage',
    'flutter_locker',
    'biometric_signature',
    'flutter_biometric_storage'
  ];

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    if (!project.usesPackage('local_auth')) {
      return RuleCheck.notApplicable('local_auth not used');
    }
    final out = <Finding>[];
    final calls = <(DartFile, CallSite)>[];
    for (final f in filesImporting(project, 'local_auth')) {
      calls.addAll(f
          .calls({'authenticate'})
          .where((c) => _isLocalAuth(f, c))
          .map((c) => (f, c)));
    }
    if (calls.isEmpty) {
      return RuleCheck.notApplicable(
          'local_auth is a dependency but no authenticate() call was found in the scanned code');
    }
    final bound = _cryptoBound.any(project.usesPackage);
    if (!bound) {
      final (f, c) = calls.first;
      out.add(at(f, c.nameIndex,
          En.protectionRulesBiometricResultIsUsedAsAPlainBoolean,
          messageAr: Ar.protectionRulesBiometricResultIsUsedAsAPlainBoolean));
    }
    for (final (f, c) in calls) {
      if (_biometricOnly(f, c) == false) {
        out.add(at(f, c.nameIndex,
            En.protectionRulesAuthenticateAllowsFallingBackToDevicePinPasscodeBiometriconly,
            messageAr: Ar
                .protectionRulesAuthenticateAllowsFallingBackToDevicePinPasscodeBiometriconly));
      }
    }
    return RuleCheck(out);
  }
}

/// Whether `x.authenticate(...)` is called on local_auth's
/// `LocalAuthentication`, not on the app's own service with a method of the
/// same name. A receiver declared with another type in the file is the
/// app's; one whose type can't be seen here (injected, read from a
/// provider) is taken as local_auth's.
bool _isLocalAuth(DartFile f, CallSite c) {
  final r = c.receiver;
  if (r == null) return false;
  if (r == 'LocalAuthentication()') return true;
  // `Service().authenticate()` is the app's; `read(provider).authenticate()`
  // can't be told apart.
  if (r.endsWith('()')) {
    final first = r[0];
    return !(first != '_' && first.toUpperCase() == first && first != '(');
  }
  const notTypes = {
    'final', 'var', 'late', 'const', 'static', 'required', 'covariant', //
    'this', 'return', 'await', 'new', 'in', 'is', 'as', 'external',
  };
  final t = f.tokens;
  for (var k = 1; k + 1 < t.length; k++) {
    if (!t[k].isIdent || t[k].text != r || t[k - 1].isPunct('.')) continue;
    final next = t[k + 1];
    // `_auth = LocalAuthentication()` / `_auth = Service()`.
    if (next.isPunct('=') && k + 2 < t.length) {
      var v = k + 2;
      while (v < t.length &&
          t[v].isIdent &&
          (t[v].text == 'const' || t[v].text == 'new')) {
        v++;
      }
      if (v + 1 < t.length && t[v].isIdent && t[v + 1].isPunct('(')) {
        final name = t[v].text;
        if (name == 'LocalAuthentication') return true;
        if (name[0].toUpperCase() == name[0] && name[0] != '_') return false;
      }
    }
    // `LocalAuthentication _auth;` / `final Service? _service,`.
    final declared = next.isPunct(';') ||
        next.isPunct('=') ||
        next.isPunct(',') ||
        next.isPunct(')') ||
        next.isPunct('}');
    if (!declared) continue;
    var ty = k - 1;
    if (t[ty].isPunct('?')) ty--;
    if (ty < 0 || !t[ty].isIdent || notTypes.contains(t[ty].text)) continue;
    return t[ty].text == 'LocalAuthentication';
  }
  return true;
}

/// The `biometricOnly` given to the call, also inside local_auth 2's
/// `AuthenticationOptions(...)`: false when it is left out (the default),
/// null when it is an expression aegis can't read. A variable is read from
/// the nearest `name = true|false` before the call, such as a parameter
/// default `{bool biometricOnly = true}`.
bool? _biometricOnly(DartFile f, CallSite c) {
  final t = f.tokens;
  for (var j = c.open + 1; j + 2 < c.close; j++) {
    if (!t[j].isIdent ||
        t[j].text != 'biometricOnly' ||
        !t[j + 1].isPunct(':')) {
      continue;
    }
    final v = t[j + 2];
    final end = t[j + 3];
    if (!(end.isPunct(',') || end.isPunct(')'))) return null;
    if (v.isIdent && v.text == 'true') return true;
    if (v.isIdent && v.text == 'false') return false;
    // A variable or parameter: set, with a value only the caller knows.
    return null;
  }
  return false;
}

class ScreenProtectionRule extends Rule {
  const ScreenProtectionRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-P09',
        title: Bilingual(En.protectionRulesNoScreenshotRecordingProtection,
            Ar.protectionRulesNoScreenshotRecordingProtection),
        description: Bilingual(
            En.protectionRulesSensitiveScreensBalancesOtpsCardsCanBeCaptured,
            Ar.protectionRulesSensitiveScreensBalancesOtpsCardsCanBeCaptured),
        fix: Bilingual(
            En.protectionRulesSetFlagSecureOnAndroidEGScreenProtectorOrFreerasp,
            Ar.protectionRulesSetFlagSecureOnAndroidEGScreenProtectorOrFreerasp),
        severity: Severity.low,
        masvs: ['MASVS-PLATFORM-3'],
        maswe: ['MASWE-0038'],
        cwe: 'CWE-200',
        profiles: _l2,
      );

  static const _packages = [
    'screen_protector',
    'flutter_windowmanager',
    'flutter_windowmanager_plus',
    'no_screenshot',
    'secure_application',
    'flutter_prevent_screenshot',
    'screen_capture_event',
  ];

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    if (!project.isFlutterApp) return RuleCheck.notApplicable();
    if (_packages.any(project.usesPackage)) return RuleCheck([]);
    if (project.androidNativeSources
        .any((s) => s.text.contains('FLAG_SECURE'))) {
      return RuleCheck([]);
    }
    for (final f in project.dartFiles) {
      if (f.source.contains('blockScreenCapture') ||
          f.source.contains('ScreenShield') ||
          f.source.contains('FLAG_SECURE')) {
        return RuleCheck([]);
      }
    }
    return RuleCheck([
      inFile(null, null, En.protectionRulesNoScreenCaptureProtectionFound,
          messageAr: Ar.protectionRulesNoScreenCaptureProtectionFound)
    ]);
  }
}

/// The `flutter build` commands of [script] that make a release of a mobile
/// app, each with its line and the offset in the script right after
/// `flutter build apk`, where options can be added. Comments, text that only mentions the command
/// (`echo`, a step's `name:`) and debug, profile and simulator builds are
/// left out.
List<({String command, int line, int optionsAt})> releaseBuildCommands(
    ProjectFile script) {
  final groovy = p.basename(script.path) == 'Jenkinsfile';
  final text = script.text
      .split('\n')
      .map((l) => _withoutLineComment(l, groovy ? '//' : '#'))
      .join('\n')
      // Flags can follow on the next line; offsets stay the same.
      .replaceAllMapped(
          RegExp(r'\\\r?\n'), (m) => m[0]!.replaceAll(RegExp('.|\n'), ' '));
  final build = RegExp(
      r'(flutter\s+build\s+(?:apk|appbundle|aab|ipa|ios)(?![\w-]))(?:(?!&&)[^\n;|])*');
  final notRelease = RegExp(
      r'\s(?:--(?:debug|profile|simulator|config-only|help)|-h)(?![\w-])');
  final onlyText =
      RegExp(r'(?:^|[\s;&|@(])(?:echo|printf|print|puts|println|UI\.\w+)[\s(]|'
          r'^\s*(?:-\s+)?(?:name|displayName|description|title|label)\s*:');
  return [
    for (final m in build.allMatches(text))
      if (!notRelease.hasMatch(m[0]!) &&
          !onlyText.hasMatch(_commandBefore(text, m.start)))
        (
          command: _unquoted(m[0]!),
          line: lineAt(script.text, m.start),
          optionsAt: m.start + m[1]!.length,
        )
  ];
}

/// [command] without the end of a quote opened before it:
/// `sh 'flutter build apk'`.
String _unquoted(String command) {
  final c = command.trim();
  final end = RegExp(r'''["'][)\s]*$''').firstMatch(c);
  if (end == null || end[0]![0].allMatches(c).length.isEven) return c;
  return c.substring(0, end.start).trim();
}

/// What comes before [offset] in the same command of the same line.
String _commandBefore(String text, int offset) => text
    .substring(text.lastIndexOf('\n', offset == 0 ? 0 : offset - 1) + 1, offset)
    .split(RegExp(r'&&|\|\||;'))
    .last;

/// [line] with the comment that starts with [mark] blanked. The mark counts
/// at the start or after a space, outside quotes.
String _withoutLineComment(String line, String mark) {
  String? quote;
  for (var i = 0; i < line.length; i++) {
    final c = line[i];
    if (quote != null) {
      if (c == quote) quote = null;
    } else if (c == '"' || c == "'") {
      quote = c;
    } else if (line.startsWith(mark, i) &&
        (i == 0 || RegExp(r'\s').hasMatch(line[i - 1]))) {
      return line.substring(0, i).padRight(line.length);
    }
  }
  return line;
}

class ObfuscationBuildRule extends Rule {
  const ObfuscationBuildRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-P10',
        title: Bilingual(En.protectionRulesReleaseBuildsWithoutObfuscate,
            Ar.protectionRulesReleaseBuildsWithoutObfuscate),
        description: Bilingual(
            En.protectionRulesWithoutObfuscateClassAndMethodNamesInLibappSo,
            Ar.protectionRulesWithoutObfuscateClassAndMethodNamesInLibappSo),
        fix: Bilingual(
            En.protectionRulesBuildReleasesWithObfuscateSplitDebugInfoBuildSymbolsAndKeepThe,
            Ar.protectionRulesBuildReleasesWithObfuscateSplitDebugInfoBuildSymbolsAndKeepThe),
        severity: Severity.medium,
        masvs: ['MASVS-RESILIENCE-3'],
        maswe: ['MASWE-0059'],
        cwe: 'CWE-656',
        profiles: _r,
      );

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    final out = <Finding>[];
    var found = false;
    for (final s in project.buildScripts) {
      for (final c in releaseBuildCommands(s)) {
        found = true;
        if (c.command.contains('--obfuscate')) continue;
        final shown = shorten(c.command, 70);
        out.add(inFile(
            s.path, c.line, En.protectionRulesHasNoObfuscate(value1: shown),
            messageAr: Ar.protectionRulesHasNoObfuscate(value1: shown)));
      }
    }
    if (!found) {
      return RuleCheck.notApplicable(
          'No release build command found in CI files (see manual check AEG-M05)');
    }
    return RuleCheck(out);
  }
}

const protectionRules = <Rule>[
  AppCheckMissingRule(),
  AppCheckDebugProviderRule(),
  PinningRule(),
  LocalAuthRule(),
  ScreenProtectionRule(),
  ObfuscationBuildRule(),
];
