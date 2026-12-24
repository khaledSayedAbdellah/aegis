/// `aegis.yaml` configuration.
library;

import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:yaml/yaml.dart';

import 'ignore_comment.dart';
import 'model.dart';
import 'rules/custom_rules.dart';
import 'util.dart';

class AegisConfig {
  AegisConfig({
    this.profile = ProfileSet.standard,
    this.lang = 'en',
    this.failOn,
    this.minScore,
    this.disabledRules = const {},
    this.exceptions = const {},
    this.exclude = const [],
    this.severityOverrides = const {},
    this.scanPackages = true,
    this.privatePackages = const [],
    this.packageMirrors = const {},
    this.baseline,
    this.langSet = false,
    this.file,
    this.mode,
    this.apk,
    this.aab,
    this.ipa,
    this.iosTarget,
    this.iosControlDevice,
    this.iosJailbreakDevice,
    this.iosResignedIpa,
    this.iosSimulator,
    this.iosSimulatorApp,
    this.iosSimulatorFlavor,
    this.iosSimulatorTarget,
    this.iosXcodeProject,
    this.iosXcodeScheme,
    this.iosXcodeConfiguration,
    this.probeApk,
    this.probeCertSha256,
    this.keepEmulators = false,
    this.clientReport = false,
    this.trackerSignatures,
    this.runtimeSecurity = const {},
    this.networkTest = const NetworkTestConfig(),
    this.customRules = const [],
    this.warnings = const [],
  });

  final ProfileSet profile;
  final String lang;

  /// Exit with code 1 when a finding at or above this severity exists.
  final Severity? failOn;

  /// Exit with code 1 when the score is below this value.
  final int? minScore;
  final Set<String> disabledRules;

  /// `ignore:` — rules whose findings are hidden until a date, with the
  /// reason, by rule id. For findings about the whole project, which have no
  /// line for an `aegis:ignore` comment.
  final Map<String, List<IgnoreNote>> exceptions;
  final List<String> exclude;
  final Map<String, Severity> severityOverrides;

  /// Also scan the Dart code of git and path dependencies.
  final bool scanPackages;

  /// `private_packages:` — names never sent to OSV or pub.dev, with `*` for
  /// any text: `acme_*`, `@acme/*`, `com.acme.*`. A Maven group covers its
  /// artifacts.
  final List<String> privatePackages;

  /// `package_mirrors:` — hosts that serve the packages of pub.dev or npm,
  /// such as a company proxy. Packages from any other private host are not
  /// looked up.
  final Set<String> packageMirrors;

  /// Baseline file, relative to the project root. Defaults to
  /// `aegis-baseline.json` when that file exists.
  final String? baseline;

  /// Whether `lang:` was given in aegis.yaml (otherwise `aegis run` follows
  /// the system language).
  final bool langSet;

  /// The aegis.yaml this was read from, if any.
  final String? file;

  /// `mode:` — what `aegis run` audits without `--mode`: code, apk, aab or ipa.
  final String? mode;

  /// The release APK to audit with `aegis run --mode apk` and `aegis
  /// probe`, as written in aegis.yaml (relative to the project or absolute).
  /// Build paths change with flavors and versions, so the developer keeps it
  /// up to date; aegis does not search build/ for it.
  final String? apk;

  /// The release App Bundle, for `--mode aab`. Same rules as [apk].
  final String? aab;
  final String? ipa;

  /// `ios_target:` — where the IPA's runtime tests run without `--ios-target`:
  /// simulator or device.
  final String? iosTarget;
  final String? iosControlDevice;
  final String? iosJailbreakDevice;
  final String? iosResignedIpa;
  final String? iosSimulator;
  final String? iosSimulatorApp;
  final String? iosSimulatorFlavor;
  final String? iosSimulatorTarget;
  final String? iosXcodeProject;
  final String? iosXcodeScheme;
  final String? iosXcodeConfiguration;

  /// Companion APK for the AAB probe, relative to the project or absolute.
  final String? probeApk;

  /// Expected SHA-256 fingerprint of the companion APK's signing certificate.
  final String? probeCertSha256;

  /// `keep_emulators: true` leaves the emulators the probe started running
  /// when it finishes, so the next run skips the boot. By default they are
  /// shut down; an emulator that was already running is always left alone.
  final bool keepEmulators;

  /// `client_report: true` writes a short report for a client or a reviewer
  /// with every audit, next to the other reports.
  final bool clientReport;
  final String? trackerSignatures;
  final Map<String, Object?> runtimeSecurity;

  /// `network_test:` — what the network test of the Android probe needs to
  /// know about the app.
  final NetworkTestConfig networkTest;

  /// `custom_rules:` — the team's own checks (ids start with `X-`).
  final List<CustomRuleSpec> customRules;

  /// What to tell the user about this file, for settings that are no longer
  /// read. A setting that is wrong is a [FormatException] instead.
  final List<String> warnings;

  /// An artifact path made absolute against [projectRoot], or null when unset.
  static String? resolve(String projectRoot, String? path) {
    if (path == null || path.trim().isEmpty) return null;
    final v = path.trim();
    return p.normalize(p.isAbsolute(v) ? v : p.join(projectRoot, v));
  }

  late final List<RegExp> _excludeRes = exclude.map(globToRegExp).toList();

  bool isExcluded(String relativePath) =>
      _excludeRes.any((r) => r.hasMatch(relativePath));

  late final List<RegExp> _privateRes = [
    for (final pattern in privatePackages)
      // `com.acme.*` is also the group com.acme itself: a name that slips
      // through is sent out.
      if (pattern.endsWith('.*'))
        _nameRe(pattern.substring(0, pattern.length - 2), r'(?:[.:].*)?')
      else
        _nameRe(pattern, '(?::.*)?')
  ];

  static RegExp _nameRe(String pattern, String tail) =>
      RegExp('^${pattern.split('*').map(RegExp.escape).join('.*')}$tail\$',
          caseSensitive: false);

  /// Whether [name] is listed in [privatePackages].
  bool isPrivatePackage(String name) =>
      _privateRes.any((r) => r.hasMatch(name));

  static const fileName = 'aegis.yaml';

  /// Loads `aegis.yaml` from [projectRoot] if present.
  static AegisConfig load(String projectRoot) {
    final f = File(p.join(projectRoot, fileName));
    if (!f.existsSync()) return AegisConfig();
    return parse(f.readAsStringSync(), file: f.path);
  }

  static AegisConfig parse(String text, {String? file}) {
    final doc = _loadYaml(text);
    if (doc == null) return AegisConfig(file: file);
    if (doc is! Map) throw const FormatException('$fileName must be a map.');

    final warnings = <String>[];
    for (final k in doc.keys) {
      final key = k.toString();
      if (_keys.contains(key)) continue;
      if (_oldKeys[key] case final version?) {
        warnings.add('$fileName: "$key" is not read since aegis $version '
            'and can be deleted.');
        continue;
      }
      // An ignored `fial_on: high` would turn the CI check off unnoticed.
      final close = _closestKey(key);
      throw FormatException('$fileName: unknown setting "$key".'
          '${close == null ? '' : ' Did you mean "$close"?'}');
    }

    ProfileSet profile = ProfileSet.standard;
    if (_path(doc['profile']) case final value?) {
      final parsed = ProfileSet.tryParse(value);
      if (parsed == null) {
        throw FormatException(
            'Unknown profile "${doc['profile']}". Use l1, l2, l1+r, l2+r or a preset like banking.');
      }
      profile = parsed;
    }

    final disabled = <String>{};
    final overrides = <String, Severity>{};
    final rules = doc['rules'];
    if (rules is Map) {
      rules.forEach((k, v) {
        final id = k.toString().toUpperCase();
        final value = v.toString().trim().toLowerCase();
        if (v == false || value == 'off') {
          disabled.add(id);
        } else if (v != true && value != 'on') {
          overrides[id] = Severity.tryParse(value) ??
              (throw FormatException('$fileName: rules: $id: "$v" is not a '
                  'severity. Use $_severities, or false to turn the rule off.'));
        }
      });
    } else if (rules != null) {
      throw const FormatException(
          '$fileName: rules must be a map, e.g. "rules: {AEG-D07: false}".');
    }

    final exclude = _list(doc, 'exclude', 'lib/generated/**');

    final lang = (_path(doc['lang']) ?? 'en').toLowerCase();
    if (lang != 'en' && lang != 'ar') {
      throw FormatException('$fileName: lang: "$lang" must be en or ar.');
    }

    return AegisConfig(
      profile: profile,
      lang: lang,
      failOn: _failOn(doc['fail_on']),
      minScore: _minScore(doc['min_score']),
      disabledRules: disabled,
      exceptions: _exceptions(doc['ignore']),
      exclude: exclude,
      severityOverrides: overrides,
      scanPackages: _flag(doc, 'scan_packages', fallback: true),
      privatePackages: _list(doc, 'private_packages', 'acme_*'),
      packageMirrors: {
        for (final v in _list(doc, 'package_mirrors', 'artifacts.example.com'))
          _host(v)
      },
      baseline: _path(doc['baseline']),
      langSet: doc['lang'] != null,
      file: file,
      mode: _choice(doc, 'mode', const ['code', 'apk', 'aab', 'ipa']),
      apk: _path(doc['apk']),
      aab: _path(doc['aab']),
      ipa: _path(doc['ipa']),
      iosTarget: _choice(doc, 'ios_target', const ['simulator', 'device']),
      iosControlDevice: _path(doc['ios_control_device']),
      iosJailbreakDevice: _path(doc['ios_jailbreak_device']),
      iosResignedIpa: _path(doc['ios_resigned_ipa']),
      iosSimulator: _path(doc['ios_simulator']),
      iosSimulatorApp: _path(doc['ios_simulator_app']),
      iosSimulatorFlavor: _path(doc['ios_simulator_flavor']),
      iosSimulatorTarget: _path(doc['ios_simulator_target']),
      iosXcodeProject: _path(doc['ios_xcode_project']),
      iosXcodeScheme: _path(doc['ios_xcode_scheme']),
      iosXcodeConfiguration: _path(doc['ios_xcode_configuration']),
      probeApk: _path(doc['probe_apk']),
      probeCertSha256: _path(doc['probe_cert_sha256']),
      keepEmulators: _flag(doc, 'keep_emulators', fallback: false),
      clientReport: _flag(doc, 'client_report', fallback: false),
      trackerSignatures: _path(doc['tracker_signatures']),
      runtimeSecurity: _runtime(doc['runtime_security']),
      networkTest: _networkTest(doc['network_test']),
      customRules: CustomRuleSpec.parseAll(doc['custom_rules']),
      warnings: warnings,
    );
  }

  /// `ignore:`, a list of `{rule, until, reason}`. A mistake is an error: a
  /// date that can't be read must not hide a problem, nor bring it back
  /// without a word.
  static Map<String, List<IgnoreNote>> _exceptions(Object? value) {
    if (value == null) return const {};
    const example = '"ignore: [{rule: AEG-P07, until: 2027-03-01, '
        'reason: planned for March}]"';
    Never fail(String problem) =>
        throw FormatException('$fileName: ignore: $problem');
    if (value is! List) fail('must be a list, e.g. $example.');
    final out = <String, List<IgnoreNote>>{};
    for (final entry in value) {
      if (entry is! Map) fail('"$entry" must be a map, e.g. $example.');
      for (final key in entry.keys) {
        if (!const {'rule', 'until', 'reason'}.contains(key)) {
          fail('unknown setting "$key". Use rule, until and reason.');
        }
      }
      final rule = _path(entry['rule'])?.toUpperCase();
      if (rule == null) fail('an entry has no rule, e.g. $example.');
      final until = _path(entry['until']);
      final reason = _path(entry['reason'])?.replaceAll(RegExp(r'\s+'), ' ');
      if (until == null && reason == null) {
        fail('$rule needs an until: date or a reason. To turn the rule off '
            'for good, use "rules: {$rule: false}".');
      }
      final day = until == null ? null : parseIsoDay(until);
      if (until != null && day == null) {
        fail('$rule: until: "$until" is not a date. Write it as YYYY-MM-DD.');
      }
      out
          .putIfAbsent(rule, () => [])
          .add(IgnoreNote(until: day, reason: reason));
    }
    return out;
  }

  static const _severities = 'critical, high, medium, low or info';

  /// `fail_on:`; null, `false`, `off` and `none` mean no limit. Anything
  /// else that is not a severity is an error: read as "no limit", a typo
  /// would make every CI run pass.
  static Severity? _failOn(Object? v) {
    final s = _path(v)?.toLowerCase();
    if (s == null || const {'false', 'off', 'none'}.contains(s)) return null;
    return Severity.tryParse(s) ??
        (throw FormatException(
            '$fileName: fail_on: "$v" is not a severity. Use $_severities.'));
  }

  static int? _minScore(Object? v) {
    final s = _path(v);
    if (s == null) return null;
    final n = int.tryParse(s);
    if (n == null || n < 0 || n > 100) {
      throw FormatException(
          '$fileName: min_score: "$v" must be a whole number from 0 to 100.');
    }
    return n;
  }

  /// A list of texts; one value alone is a list of one.
  static List<String> _list(Map doc, String key, String example) {
    final v = doc[key];
    if (v is Map || v is List && v.any((e) => e is Map || e is List)) {
      throw FormatException(
          '$fileName: $key must be a list, e.g. "$key: [$example]".');
    }
    return [
      for (final e in v is List ? v : [v])
        if (e != null) e.toString().trim()
    ];
  }

  /// The host of a `package_mirrors:` entry: a host name or a URL.
  static String _host(String v) {
    final uri = Uri.tryParse(v.contains('://') ? v : 'https://$v');
    if (uri == null || !RegExp(r'^[\w.\-]+$').hasMatch(uri.host)) {
      throw FormatException('$fileName: package_mirrors: "$v" is not a host, '
          'e.g. artifacts.example.com.');
    }
    return uri.host.toLowerCase();
  }

  static bool _flag(Map doc, String key, {required bool fallback}) {
    final v = doc[key];
    if (v == null) return fallback;
    if (v is bool) return v;
    throw FormatException('$fileName: $key: "$v" must be true or false.');
  }

  static Map<String, Object?> _runtime(Object? value) {
    if (value == null) return const {};
    if (value is! Map) {
      throw const FormatException('runtime_security must be a map');
    }
    return value.map((k, v) => MapEntry(k.toString(), v));
  }

  static NetworkTestConfig _networkTest(Object? value) {
    if (value == null) return const NetworkTestConfig();
    Never fail(String problem) =>
        throw FormatException('$fileName: network_test: $problem');
    if (value is! Map) {
      fail('must be a map, e.g. "network_test: {pinned_hosts: '
          '[api.example.com]}".');
    }
    for (final key in value.keys) {
      if (!const {'pinned_hosts', 'flow'}.contains(key)) {
        fail('unknown setting "$key". Use pinned_hosts and flow.');
      }
    }
    final hosts = <String>{};
    for (final v in _list(value, 'pinned_hosts', 'api.example.com')) {
      // Compared with the name in the TLS handshake: no scheme, port or path.
      if (!RegExp(r'^[a-zA-Z0-9_]([a-zA-Z0-9_.-]*[a-zA-Z0-9])?$').hasMatch(v)) {
        fail('pinned_hosts: "$v" must be a host name only, '
            'e.g. api.example.com.');
      }
      hosts.add(v.toLowerCase());
    }
    final flow = value['flow'];
    if (flow is Map || flow is List) fail('flow must be the path of a file.');
    return NetworkTestConfig(pinnedHosts: hosts.toList(), flow: _path(flow));
  }

  static String? _path(Object? v) {
    final s = v?.toString().trim();
    // init includes editable placeholders for optional paths, IDs and flavors.
    // They must not select a device or become a literal filesystem path.
    return s == null || s.isEmpty || RegExp(r'^<[a-z][a-z0-9-]*>$').hasMatch(s)
        ? null
        : s;
  }

  /// One of [allowed], or null when [key] is unset.
  static String? _choice(Map doc, String key, List<String> allowed) {
    final value = _path(doc[key])?.toLowerCase();
    if (value == null || allowed.contains(value)) return value;
    throw FormatException(
        '$fileName: $key: "$value" must be one of ${allowed.join(', ')}.');
  }

  static Object? _loadYaml(String text) {
    try {
      return loadYaml(text);
    } on YamlException catch (e) {
      throw FormatException('Invalid $fileName: ${e.message}');
    }
  }

  AegisConfig copyWith({
    ProfileSet? profile,
    String? lang,
    Severity? failOn,
    int? minScore,
    bool clearFailOn = false,
    bool clearMinScore = false,
  }) =>
      AegisConfig(
        profile: profile ?? this.profile,
        lang: lang ?? this.lang,
        failOn: clearFailOn ? null : failOn ?? this.failOn,
        minScore: clearMinScore ? null : minScore ?? this.minScore,
        disabledRules: disabledRules,
        exceptions: exceptions,
        exclude: exclude,
        severityOverrides: severityOverrides,
        scanPackages: scanPackages,
        privatePackages: privatePackages,
        packageMirrors: packageMirrors,
        baseline: baseline,
        langSet: lang != null || langSet,
        file: file,
        mode: mode,
        apk: apk,
        aab: aab,
        ipa: ipa,
        iosTarget: iosTarget,
        iosControlDevice: iosControlDevice,
        iosJailbreakDevice: iosJailbreakDevice,
        iosResignedIpa: iosResignedIpa,
        iosSimulator: iosSimulator,
        iosSimulatorApp: iosSimulatorApp,
        iosSimulatorFlavor: iosSimulatorFlavor,
        iosSimulatorTarget: iosSimulatorTarget,
        iosXcodeProject: iosXcodeProject,
        iosXcodeScheme: iosXcodeScheme,
        iosXcodeConfiguration: iosXcodeConfiguration,
        probeApk: probeApk,
        probeCertSha256: probeCertSha256,
        keepEmulators: keepEmulators,
        clientReport: clientReport,
        trackerSignatures: trackerSignatures,
        runtimeSecurity: runtimeSecurity,
        networkTest: networkTest,
        customRules: customRules,
        warnings: warnings,
      );
}

/// `network_test:` of aegis.yaml.
class NetworkTestConfig {
  const NetworkTestConfig({this.pinnedHosts = const [], this.flow});

  /// The app's own hosts that must refuse any certificate but the pinned one.
  final List<String> pinnedHosts;

  /// A Maestro flow that takes the app to where it calls them.
  final String? flow;

  bool get isSet => pinnedHosts.isNotEmpty || flow != null;
}

/// Every key of aegis.yaml.
const _keys = {
  'profile', 'lang', 'fail_on', 'min_score', 'rules', 'ignore', //
  'exclude',
  'scan_packages', 'private_packages', 'package_mirrors', 'baseline', 'mode',
  'apk',
  'aab', 'ipa', 'probe_apk',
  'probe_cert_sha256', 'keep_emulators', 'client_report', 'ios_target',
  'ios_control_device',
  'ios_jailbreak_device', 'ios_resigned_ipa', 'ios_simulator',
  'ios_simulator_app', 'ios_simulator_flavor', 'ios_simulator_target',
  'ios_xcode_project', 'ios_xcode_scheme', 'ios_xcode_configuration',
  'tracker_signatures', 'custom_rules', 'runtime_security', 'network_test',
};

/// Keys older versions read: reported, so they can be deleted.
const _oldKeys = {'rasp': '2.0.0'};

/// The known key [key] was probably meant to be, or null.
String? _closestKey(String key) {
  final k = key.toLowerCase().replaceAll('-', '_');
  if (_keys.contains(k)) return k;
  final limit = k.length < 5 ? 1 : 2;
  for (final known in _keys) {
    if (editDistance(k, known, limit) <= limit) return known;
  }
  return null;
}
