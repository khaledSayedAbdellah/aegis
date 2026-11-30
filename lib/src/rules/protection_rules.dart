/// Rules that verify protections are wired correctly, not just installed.
///
/// This is what makes aegis different from a plain checklist scanner: it
/// checks whether your RASP is started, configured for *your* app, and whether
/// a detected threat triggers a real reaction.
library;

import '../l10n/messages.g.dart';

import 'dart:convert';
import 'dart:io';

import 'package:xml/xml.dart';

import '../dart_scanner.dart';
import '../model.dart';
import '../project.dart';
import '../project/package_roots.dart';
import '../security/evidence.dart';
import '../security/firebase_usage.dart';
import '../security/rasp_binary.dart';
import '../security/rasp_detection.dart';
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

/// Calls to [name] whose receiver chain contains all of [receivers].
List<(DartFile, CallSite)> findCalls(Project p, Set<String> names,
    {List<String> receivers = const []}) {
  final out = <(DartFile, CallSite)>[];
  for (final f in p.dartFiles) {
    for (final c in f.calls(names)) {
      if (receivers.every(c.receivers.contains)) out.add((f, c));
    }
  }
  return out;
}

final _localLogging = RegExp(
    r'^(await\s+)?(print|debugPrint|log|developer\s*\.\s*log|_?log(ger)?\s*\.\s*\w+|Logger\s*\(\s*\)\s*\.\s*\w+|debugger|assert)\s*\(');

/// Whether the callback value at [a] does nothing but local logging.
/// Returns null when it cannot be decided (e.g. a tear-off defined elsewhere).
bool? isTrivialReaction(Project p, DartFile f, Arg a) {
  final first = f.tokens[a.start];
  if (a.start == a.end) {
    if (first.isIdent && first.text == 'null') return true;
    if (first.isIdent) {
      // Tear-off: look for the function body in the same or other files.
      for (final file in [f, ...p.dartFiles.where((x) => x != f)]) {
        final body = file.functionBody(first.text);
        if (body != null) return _trivialBody(file, body.start, body.end);
      }
      return null;
    }
  }
  if (first.isPunct('(')) {
    final close = f.matchOf(a.start);
    if (close == null || close >= a.end) return null;
    var b = close + 1;
    final asyncTok = f.at(b);
    if (asyncTok != null && asyncTok.isIdent && asyncTok.text == 'async') b++;
    return _trivialBody(f, b, a.end);
  }
  return null;
}

bool _trivialBody(DartFile f, int start, int end) {
  final t = f.at(start);
  if (t == null) return true;
  if (t.isPunct('=>')) {
    final expr = f.text(start + 1, end).trim();
    if (expr.isEmpty || expr == 'null' || expr == '{}') return true;
    return _localLogging.hasMatch(expr);
  }
  if (t.isPunct('{')) {
    final close = f.matchOf(start) ?? end;
    if (close == start + 1) return true; // empty block
    final statements = <String>[];
    var s = start + 1;
    var k = start + 1;
    while (k < close) {
      final tk = f.tokens[k];
      if (tk.isPunct('{') || tk.isPunct('(') || tk.isPunct('[')) {
        final m = f.matchOf(k);
        if (m != null && m < close) {
          k = m + 1;
          continue;
        }
      }
      if (tk.isPunct(';')) {
        statements.add(f.text(s, k - 1).trim());
        s = k + 1;
      }
      k++;
    }
    if (s < close) statements.add(f.text(s, close - 1).trim());
    return statements
        .where((st) => st.isNotEmpty && st != 'return')
        .every(_localLogging.hasMatch);
  }
  return false;
}

/// `applicationId` from the app Gradle file.
String? androidApplicationId(Project p) {
  final g = p.appGradle;
  if (g == null) return null;
  final m = RegExp(r'''applicationId\s*(=\s*)?["']([^"']+)["']''')
      .firstMatch(stripCComments(g.text));
  return m?.group(2);
}

/// `PRODUCT_BUNDLE_IDENTIFIER` values of the Runner target.
Set<String> iosBundleIds(Project p) {
  final f = File(p.abs('ios/Runner.xcodeproj/project.pbxproj'));
  if (!f.existsSync()) return const {};
  final ids = <String>{};
  for (final m in RegExp(r'PRODUCT_BUNDLE_IDENTIFIER\s*=\s*"?([^";]+)"?;')
      .allMatches(f.readAsStringSync())) {
    final id = m.group(1)!.trim();
    if (id.endsWith('RunnerTests') || id.contains(r'$(')) continue;
    ids.add(id);
  }
  return ids;
}

/// The hashes given to `signingCertHashes`, and whether they are a list
/// literal: `[...]`, `const [...]`, `<String>[...]`, over any number of
/// lines, or a variable holding one (`signingCertHashes: kHashes`, declared
/// in any file of the project).
///
/// [count] is the number of elements in the list, [values] the ones whose
/// value could be read: a string literal (adjacent literals joined), a
/// constant holding one, or freeRASP's
/// `hashConverter.fromSha256toBase64(...)` of either, converted here the way
/// the package does. An element built any other way (a function of the
/// app's, a getter) still counts but has no value, so [count] can be larger
/// than `values.length`. When the argument is not a list literal of plain
/// elements (a call, a map lookup, a list built with `for`, `if` or `...`),
/// [literal] is false and nothing is read: the hashes are there, and their
/// number and values are only known at run time.
({List<String> values, int count, bool literal}) signingHashes(
    Project project, DartFile f, Arg a) {
  var start = a.start;
  if (f.tokens[start].isIdent && f.tokens[start].text == 'const') start++;
  if (f.at(start)?.isPunct('<') ?? false) {
    while (start <= a.end && !f.tokens[start].isPunct('>')) {
      start++;
    }
    start++;
  }
  if (f.at(start)?.isPunct('[') ?? false) {
    return _hashList(project, f, start);
  }
  // A variable: `const kHashes = [...]` here or in another file.
  final t = f.tokens[a.start];
  if (a.start == a.end && t.isIdent) {
    final decl = _declaration(project, f, t.text, accept: (file, s, e) {
      for (var k = s; k <= e; k++) {
        if (file.tokens[k].isPunct('[')) return true;
      }
      return false;
    });
    if (decl != null) {
      var open = decl.start;
      while (!decl.file.tokens[open].isPunct('[')) {
        open++;
      }
      return _hashList(project, decl.file, open);
    }
  }
  return (values: const <String>[], count: 0, literal: false);
}

({List<String> values, int count, bool literal}) _hashList(
    Project project, DartFile f, int open) {
  if (f.matchOf(open) == null) {
    return (values: const <String>[], count: 0, literal: true);
  }
  final elements = f.args(open);
  // `for`, `if` and spread elements build the list at run time: the list is
  // there, but how many hashes it holds and which is not read.
  if (!elements.every(f.isPlainElement)) {
    return (values: const <String>[], count: elements.length, literal: false);
  }
  final values = <String>[];
  for (final e in elements) {
    final v = _hashValue(project, f, e.start, e.end);
    if (v != null) values.add(v);
  }
  return (values: values, count: elements.length, literal: true);
}

/// The value of one `signingCertHashes` element, or null when it can't be
/// read.
String? _hashValue(Project project, DartFile f, int start, int end,
    {int depth = 0}) {
  if (depth > 4) return null;
  final s = _constString(project, f, start, end);
  if (s != null) return s;
  // `hashConverter.fromSha256toBase64(x)` or `HashConverter()...(x)`.
  if (f.tokens[end].isPunct(')')) {
    final open = f.matchOf(end);
    if (open != null &&
        open > start &&
        f.tokens[open - 1].isIdent &&
        f.tokens[open - 1].text == 'fromSha256toBase64' &&
        open + 1 < end) {
      final hex = _hashValue(project, f, open + 1, end - 1, depth: depth + 1);
      if (hex == null) return null;
      final clean = hex.replaceAll(RegExp(r'[\s:]'), '');
      if (RegExp(r'^[0-9A-Fa-f]{64}$').hasMatch(clean)) {
        return base64.encode([
          for (var i = 0; i < 64; i += 2)
            int.parse(clean.substring(i, i + 2), radix: 16)
        ]);
      }
      // Wrong length: not a SHA-256, and not worth a "hex" finding either.
      // A placeholder is kept so it is still reported as one.
      return RegExp(r'^[0-9A-Fa-f]+$').hasMatch(clean) ? null : hex;
    }
  }
  return null;
}

/// The string tokens [start]..[end] stand for: plain string literals
/// (adjacent ones joined) or one identifier declared as such, in any file of
/// the project. Null for anything else: a call such as `idFor('prod')` or
/// `Env.get('TEAM_ID')` is not its argument.
String? _constString(Project project, DartFile f, int start, int end) {
  final s = _stringValue(f, start, end);
  if (s != null) return s;
  if (start == end && f.tokens[start].isIdent) {
    final decl = _declaration(project, f, f.tokens[start].text,
        accept: (file, s, e) => _stringValue(file, s, e) != null);
    return decl == null ? null : _stringValue(decl.file, decl.start, decl.end);
  }
  return null;
}

/// The strings of a `[...]` / `const <String>[...]` argument whose elements
/// [_constString] can read, or of a single such value. Elements it can't
/// read are left out.
List<String> _constStrings(Project project, DartFile f, Arg a) {
  var start = a.start;
  if (f.tokens[start].isIdent && f.tokens[start].text == 'const') start++;
  if (f.at(start)?.isPunct('<') ?? false) {
    while (start <= a.end && !f.tokens[start].isPunct('>')) {
      start++;
    }
    start++;
  }
  if (start <= a.end && f.tokens[start].isPunct('[')) {
    final out = <String>[];
    for (final e in f.args(start)) {
      final v = _constString(project, f, e.start, e.end);
      if (v != null) out.add(v);
    }
    return out;
  }
  final v = _constString(project, f, a.start, a.end);
  if (v != null) return [v];
  // A list constant: `bundleIds: kIds`.
  if (a.start == a.end && f.tokens[a.start].isIdent) {
    final decl = _declaration(project, f, f.tokens[a.start].text,
        accept: (file, s, e) =>
            file.tokens[s].isPunct('[') ||
            (file.tokens[s].isIdent &&
                file.tokens[s].text == 'const' &&
                s < e &&
                file.tokens[s + 1].isPunct('[')));
    if (decl != null) {
      return _constStrings(project, decl.file, Arg(null, decl.start, decl.end));
    }
  }
  return const [];
}

/// The text of tokens [start]..[end] when they are only plain string
/// literals (adjacent ones joined, as Dart does), otherwise null.
String? _stringValue(DartFile f, int start, int end) {
  final b = StringBuffer();
  for (var k = start; k <= end; k++) {
    final t = f.tokens[k];
    if (!t.isString || t.interpolated) return null;
    b.write(t.value ?? '');
  }
  return b.toString();
}

/// Whether the declaration of the name at [k] is `const` or `final`
/// (`static const String _x =`, `final x =`): an assignment such as `x = y;`
/// or a mutable variable says nothing about the value at the call.
bool _immutable(List<Tok> tokens, int k) {
  for (var j = k - 1; j >= 0 && k - j <= 6; j--) {
    final t = tokens[j];
    if (t.isPunct(';') || t.isPunct('{') || t.isPunct('}') || t.isPunct('(')) {
      return false;
    }
    if (t.isIdent && (t.text == 'const' || t.text == 'final')) return true;
  }
  return false;
}

/// The initializer of `name = ...;` in [f] or any other Dart file of the
/// project, as a token range, for the first declaration [accept] agrees
/// with.
({DartFile file, int start, int end})? _declaration(
    Project project, DartFile f, String name,
    {required bool Function(DartFile file, int start, int end) accept}) {
  for (final file in [f, ...project.dartFiles.where((d) => d != f)]) {
    final tokens = file.tokens;
    for (var k = 1; k + 1 < tokens.length; k++) {
      final n = tokens[k];
      if (!n.isIdent || n.text != name || !tokens[k + 1].isPunct('=')) {
        continue;
      }
      if (tokens[k - 1].isPunct('.')) continue;
      if (!_immutable(tokens, k)) continue;
      var e = k + 2;
      while (e < tokens.length && !tokens[e].isPunct(';')) {
        final m = tokens[e].kind == TokKind.punct ? file.matchOf(e) : null;
        e = (m != null && m > e) ? m + 1 : e + 1;
      }
      if (e >= tokens.length || e == k + 2) continue;
      if (accept(file, k + 2, e - 1)) {
        return (file: file, start: k + 2, end: e - 1);
      }
    }
  }
  return null;
}

// ---------------------------------------------------------------------------

class RaspPresenceRule extends Rule {
  const RaspPresenceRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-P01',
        title: Bilingual(En.protectionRulesNoRuntimeProtectionRasp,
            Ar.protectionRulesNoRuntimeProtectionRasp),
        description: Bilingual(
            En.protectionRulesWithoutRaspTheAppCannotTellWhenIt,
            Ar.protectionRulesWithoutRaspTheAppCannotTellWhenIt),
        fix: Bilingual(En.protectionRulesAddARaspSdkSuchAsFreeraspStart,
            Ar.protectionRulesAddARaspSdkSuchAsFreeraspStart),
        severity: Severity.high,
        masvs: ['MASVS-RESILIENCE-1', 'MASVS-RESILIENCE-4'],
        maswe: ['MASWE-0051', 'MASWE-0064', 'MASWE-0065'],
        cwe: 'CWE-919',
        profiles: _r,
      );

  @override
  Future<RuleCheck> check(Project project, ProfileSet profile) async {
    final apk = project.apk, ipa = project.ipa;
    // Without source, protection is read from the compiled app.
    final binary = !project.hasSource;
    final artifact = apk?.kind ?? 'IPA';
    final Set<String> platforms;
    RaspInventory found;
    PackageRoots? packages;
    var unread = const <String>[];
    if (binary) {
      if (apk == null && ipa == null) return RuleCheck.notApplicable();
      platforms = {apk != null ? raspAndroid : raspIos};
      final declared = project.config.raspPackages;
      final notProtection = project.config.notProtection;
      found = apk != null
          ? detectApkRasp(apk, declared: declared, notProtection: notProtection)
          : detectIpaRasp(ipa!,
              declared: declared, notProtection: notProtection);
    } else {
      var targets = {
        if (project.hasAndroid) raspAndroid,
        if (project.hasIos) raspIos,
      };
      // A Flutter app without its platform folders (not created yet, or kept
      // elsewhere) still ships to both.
      if (targets.isEmpty && project.isFlutterApp) {
        targets = {raspAndroid, raspIos};
      }
      if (targets.isEmpty) return RuleCheck.notApplicable();
      platforms = targets;
      found = detectRasp(project, platforms);
      // Other packages only count when their code checks the device: that
      // needs their files, so resolve them when something is still missing.
      final toScan = raspPackagesToScan(project);
      if (toScan.isNotEmpty && !platforms.every(found.coversWithSdk)) {
        packages = await resolvePackageRoots(project.root, toScan,
            pubGet: project.pubGet, offline: project.offline);
        found = detectRasp(project, platforms, roots: packages.roots);
        unread = toScan.where((n) => !packages!.roots.containsKey(n)).toList()
          ..sort();
      }
    }
    String label(String platform) =>
        platform == raspAndroid ? 'Android' : 'iOS';
    String labels(Iterable<String> platforms) =>
        [raspAndroid, raspIos].where(platforms.contains).map(label).join(', ');
    String checks(Iterable<String> checks) => [
          raspRoot,
          raspJailbreak,
          raspDebugger,
          raspHooking,
          raspEmulator,
          raspVirtualization
        ]
            .where(checks.contains)
            .map((c) => c == raspHooking ? 'hooking (Frida/Xposed)' : c)
            .join(', ');
    final artifactFile = apk?.fileName ?? ipa?.label ?? '.';
    void evidence(
            String file, String en, String ar, Map<String, Object?> data) =>
        project.securityEvidence.add(SecurityEvidence(
            meta.id, binary ? artifactFile : file, Bilingual(en, ar),
            status: 'facts', data: {...data, 'runtimeVerified': false}));

    for (final s in found.sdks) {
      final on = labels(s.platforms);
      final (en, ar) = switch (s.kind) {
        'package' => (
            En.raspFoundPackage(platforms: on, name: s.name, file: s.file),
            Ar.raspFoundPackage(platforms: on, name: s.name, file: s.file)
          ),
        'package-name' => (
            En.raspFoundPackageName(platforms: on, name: s.name, file: s.file),
            Ar.raspFoundPackageName(platforms: on, name: s.name, file: s.file)
          ),
        'package-code' => (
            En.raspFoundPackageCode(
                platforms: on,
                name: s.name,
                checks: checks(s.checks),
                file: s.file),
            Ar.raspFoundPackageCode(
                platforms: on,
                name: s.name,
                checks: checks(s.checks),
                file: s.file)
          ),
        'config' => (
            En.raspFoundConfig(platforms: on, name: s.name, file: s.file),
            Ar.raspFoundConfig(platforms: on, name: s.name, file: s.file)
          ),
        'binary' => (
            En.raspFoundBinary(platforms: on, name: s.name, file: s.file),
            Ar.raspFoundBinary(platforms: on, name: s.name, file: s.file)
          ),
        _ => (
            En.raspFoundSdk(platforms: on, name: s.name, file: s.file),
            Ar.raspFoundSdk(platforms: on, name: s.name, file: s.file)
          ),
      };
      evidence(s.file, en, ar, {
        'source': s.kind,
        'name': s.name,
        'platforms': s.platforms.toList()..sort(),
      });
    }
    for (final l in found.libraries) {
      final on = labels(l.platforms);
      evidence(
          l.file,
          En.raspLibraryChecks(
              name: l.name,
              checks: checks(l.checks),
              platforms: on,
              file: l.file),
          Ar.raspLibraryChecks(
              name: l.name,
              checks: checks(l.checks),
              platforms: on,
              file: l.file),
          {
            'source': 'library',
            'name': l.name,
            'platforms': l.platforms.toList()..sort(),
            'checks': l.checks.toList()..sort(),
            'countsAsProtection': false,
          });
    }
    final uncertainEn = <String>[], uncertainAr = <String>[];
    for (final platform in [raspAndroid, raspIos].where(platforms.contains)) {
      final custom = found.custom[platform];
      if (custom == null) continue;
      final files = {for (final f in custom.values) ...f}.toList()..sort();
      final shown = files.take(5).join(', ');
      final maybe = found.uncertain[platform];
      final data = {
        'source': 'custom',
        'platform': platform,
        'checks': {
          for (final e in custom.entries) e.key: e.value.toList()..sort()
        },
      };
      if (maybe != null && !found.coversWithSdk(platform)) {
        final libraries = (maybe.toList()..sort()).join(', ');
        final en = En.raspUncertain(
            platform: label(platform),
            checks: checks(custom.keys),
            artifact: artifact,
            files: shown,
            libraries: libraries);
        final ar = Ar.raspUncertain(
            platform: label(platform),
            checks: checks(custom.keys),
            artifact: artifact,
            files: shown,
            libraries: libraries);
        uncertainEn.add(en);
        uncertainAr.add(ar);
        evidence(files.first, en, ar, {
          ...data,
          'mayBelongTo': maybe.toList()..sort(),
          'countsAsProtection': false,
        });
        continue;
      }
      evidence(
          files.first,
          En.raspFoundCustom(
              platform: label(platform),
              checks: checks(custom.keys),
              files: shown),
          Ar.raspFoundCustom(
              platform: label(platform),
              checks: checks(custom.keys),
              files: shown),
          data);
    }
    if (packages != null) {
      final command = packages.command;
      final names = unread.take(5).join(', ');
      final (String, String)? note;
      if (unread.isEmpty) {
        note = command == null
            ? null
            : packages.created
                ? (
                    En.raspPubGetRanCreated(command: command),
                    Ar.raspPubGetRanCreated(command: command)
                  )
                : (
                    En.raspPubGetRan(command: command),
                    Ar.raspPubGetRan(command: command)
                  );
      } else {
        note = switch (packages.issue) {
          'tool-missing' => (
              En.raspPubGetUnavailable(packages: names, command: command!),
              Ar.raspPubGetUnavailable(packages: names, command: command)
            ),
          'failed' => (
              En.raspPubGetFailed(packages: names, command: command!),
              Ar.raspPubGetFailed(packages: names, command: command)
            ),
          _ => (
              En.raspPackagesNotResolved(packages: names),
              Ar.raspPackagesNotResolved(packages: names)
            ),
        };
      }
      if (note != null) {
        evidence('pubspec.yaml', note.$1, note.$2, {
          'source': 'packages',
          if (command != null) 'command': command,
          if (packages.issue != null) 'issue': packages.issue,
          'unread': unread,
        });
      }
    }
    if (found.unreadable) {
      return RuleCheck.incompleteLocalized(
          En.raspBinaryEncrypted, Ar.raspBinaryEncrypted);
    }

    final home = binary
        ? (String _) => artifactFile
        : File(project.abs('pubspec.yaml')).existsSync()
            ? (String _) => 'pubspec.yaml'
            : (String platform) =>
                (platform == raspAndroid
                        ? project.androidNativeSources
                        : project.iosNativeSources)
                    .firstOrNull
                    ?.path ??
                '.';
    final out = <Finding>[];
    for (final platform in [raspAndroid, raspIos].where(platforms.contains)) {
      if (found.coversWithSdk(platform)) continue;
      final custom = found.custom[platform] ?? const {};
      final integrity = raspIntegrityCheck(platform);
      if (!custom.containsKey(integrity)) {
        final libraries = found.librariesChecking(platform).join(', ');
        final (en, ar) = libraries.isNotEmpty
            ? (
                En.raspLibraryOnly(
                    platform: label(platform),
                    check: integrity,
                    libraries: libraries),
                Ar.raspLibraryOnly(
                    platform: label(platform),
                    check: integrity,
                    libraries: libraries)
              )
            : binary
                ? (
                    En.raspNoneBinary(
                        platform: label(platform),
                        check: integrity,
                        artifact: artifact),
                    Ar.raspNoneBinary(
                        platform: label(platform),
                        check: integrity,
                        artifact: artifact)
                  )
                : (
                    En.raspNone(platform: label(platform), check: integrity),
                    Ar.raspNone(platform: label(platform), check: integrity)
                  );
        out.add(inFile(home(platform), null, en, messageAr: ar));
        continue;
      }
      if (found.uncertain.containsKey(platform)) continue;
      final missing = [raspDebugger, raspHooking]
          .where((c) => !custom.containsKey(c))
          .toList();
      if (missing.isEmpty) continue;
      final file =
          binary ? artifactFile : (custom[integrity]!.toList()..sort()).first;
      out.add(inFile(
          file,
          null,
          En.raspPartial(
              platform: label(platform),
              found: checks(custom.keys),
              missing: checks(missing)),
          messageAr: Ar.raspPartial(
              platform: label(platform),
              found: checks(custom.keys),
              missing: checks(missing))));
    }
    if (out.isNotEmpty) {
      for (final (name, file) in found.unused) {
        out.add(inFile(file, null, En.raspUnused(name: name),
            messageAr: Ar.raspUnused(name: name)));
      }
    }
    if (out.isEmpty && uncertainEn.isNotEmpty) {
      return RuleCheck.evidenceOnly(
          uncertainEn.join(' '), uncertainAr.join(' '));
    }
    return RuleCheck(out);
  }
}

class FreeRaspWiringRule extends Rule {
  const FreeRaspWiringRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-P02',
        title: Bilingual(En.protectionRulesMissingFreeraspStartupWiring,
            Ar.protectionRulesMissingFreeraspStartupWiring),
        description: Bilingual(
            En.protectionRulesFreeraspOnlyProtectsTheAppAfterTalsecInstanceStartConfigRuns,
            Ar.protectionRulesFreeraspOnlyProtectsTheAppAfterTalsecInstanceStartConfigRuns),
        fix: Bilingual(
            En.protectionRulesInMainWidgetsflutterbindingEnsureinitializedTalsecInstanceAttachlistenerCallbackAwaitTalsecInstanceStartConfig,
            Ar.protectionRulesInMainWidgetsflutterbindingEnsureinitializedTalsecInstanceAttachlistenerCallbackAwaitTalsecInstanceStartConfig),
        severity: Severity.critical,
        masvs: ['MASVS-RESILIENCE-1'],
        maswe: ['MASWE-0051'],
        cwe: 'CWE-693',
        profiles: _all,
      );

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    if (!project.usesPackage('freerasp')) {
      return RuleCheck.notApplicable('freerasp not used');
    }
    const methods = {'start', 'attachListener'};
    final candidates =
        findCalls(project, methods, receivers: ['instance', 'Talsec']);
    final entry =
        project.dartFiles.where((f) => f.path == 'lib/main.dart').firstOrNull;
    final body = entry?.functionBody('main', topLevel: true);
    final direct = <String, int>{};
    if (entry != null && body != null) {
      // Only direct statements in the conventional entry point qualify.
      // Helpers, conditional code and alternate entry points need review.
      final imports = <String>{};
      final tokens = entry.tokens;
      for (var i = 0; i + 1 < body.start; i++) {
        if (tokens[i].text != 'import' ||
            !(tokens[i + 1].value ?? '').startsWith('package:freerasp/')) {
          continue;
        }
        final end = tokens.indexWhere((t) => t.isPunct(';'), i + 2);
        if (end == i + 2) imports.add('Talsec');
        if (end == i + 4 && tokens[i + 2].text == 'as') {
          imports.add('${tokens[i + 3].text}.Talsec');
        }
      }
      // A local declaration with the same identifier makes the binding ambiguous.
      imports.removeWhere((name) {
        final identifier = name.split('.').first;
        for (var i = 1; i < tokens.length - 1; i++) {
          if (tokens[i].text != identifier) continue;
          final previous = tokens[i - 1];
          final next = tokens[i + 1];
          if ({
                'class',
                'enum',
                'mixin',
                'typedef',
                'type',
                'final',
                'var',
                'const'
              }.contains(previous.text) ||
              previous.isIdent && next.isPunct('=')) {
            return true;
          }
        }
        return false;
      });
      var statementStart = body.start + 1;
      final calls = {for (final c in entry.calls(methods)) c.nameIndex: c};
      for (var i = statementStart; i < body.end; i++) {
        if (tokens[i].isPunct(';')) {
          statementStart = i + 1;
          continue;
        }
        if (tokens[i].isPunct('{') ||
            tokens[i].text == 'return' ||
            tokens[i].text == 'throw') {
          break;
        }
        final c = calls[i];
        if (c != null &&
            c.close + 1 < tokens.length &&
            tokens[c.close + 1].isPunct(';') &&
            entry.args(c.open).isNotEmpty) {
          final first = tokens[statementStart].text == 'await'
              ? statementStart + 1
              : statementStart;
          final receiver = tokens.sublist(first, i).map((t) => t.text).join();
          if (imports.any((name) => receiver == '$name.instance.')) {
            direct.putIfAbsent(c.name, () => i);
          }
        }
        final end = entry.matchOf(i);
        if (end != null && end > i) i = end;
      }
    }
    if (direct.length == methods.length &&
        direct['attachListener']! < direct['start']!) {
      return RuleCheck([]);
    }
    final found = candidates.map((c) => c.$2.name).toSet();
    final findings = [
      if (!found.contains('start'))
        inFile('pubspec.yaml', null,
            En.protectionRulesNoFreeraspStartCallWasFoundInThe,
            messageAr: Ar.protectionRulesNoFreeraspStartCallWasFoundInThe),
      if (!found.contains('attachListener'))
        inFile('pubspec.yaml', null,
            En.protectionRulesNoFreeraspListenerRegistrationWasFoundInThe,
            messageAr:
                Ar.protectionRulesNoFreeraspListenerRegistrationWasFoundInThe),
    ];
    final indirect = candidates.isEmpty &&
        project.dartFiles
            .any((f) => f.tokens.any((t) => t.isIdent && t.text == 'Talsec'));
    if (indirect) {
      return RuleCheck.incompleteLocalized(
          En.raspIndirectUnresolved, Ar.raspIndirectUnresolved);
    }
    if (body == null || direct.length != found.length || findings.isEmpty) {
      return RuleCheck.incompleteLocalized(
          En.raspOrderUnverified, Ar.raspOrderUnverified, findings);
    }
    return RuleCheck(findings);
  }
}

class FreeRaspConfigRule extends Rule {
  const FreeRaspConfigRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-P03',
        title: Bilingual(En.protectionRulesFreeraspIsMisconfigured,
            Ar.protectionRulesFreeraspIsMisconfigured),
        description: Bilingual(
            En.protectionRulesFreeraspChecksTheAppAgainstThePackageName,
            Ar.protectionRulesFreeraspChecksTheAppAgainstThePackageName),
        fix: Bilingual(En.protectionRulesUseYourRealApplicationidBundleIdsThe,
            Ar.protectionRulesUseYourRealApplicationidBundleIdsThe),
        severity: Severity.high,
        masvs: ['MASVS-RESILIENCE-2'],
        maswe: ['MASWE-0057'],
        cwe: 'CWE-693',
        profiles: _all,
      );

  /// Values copied from the freeRASP documentation/example.
  static const _docValues = [
    'aheaditec',
    'freeraspExample',
    'AKoRuyLMM91E7lX/Zqp3u4jMmd0A7hH/Iqozu0TMVd0='
  ];

  bool _placeholder(String v) {
    final l = v.toLowerCase();
    return v.trim().isEmpty ||
        _docValues.any((d) => v.contains(d)) ||
        l.contains('your') ||
        l.contains('xxx') ||
        l.contains('todo') ||
        l.contains('replace') ||
        l == 'hash' ||
        l.contains('...');
  }

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    if (!project.usesPackage('freerasp')) return RuleCheck.notApplicable();
    final out = <Finding>[];
    final configs = findCalls(project, {'TalsecConfig'});
    if (configs.isEmpty) {
      return RuleCheck.notApplicable('No TalsecConfig found');
    }
    for (final (f, c) in configs) {
      final args = f.args(c.open);
      final isProd = f.namedArg(args, 'isProd');
      if (isProd != null) {
        final v = f.text(isProd.start, isProd.end).replaceAll(' ', '');
        if (v == 'false' ||
            v == 'kDebugMode' ||
            v == '!kReleaseMode' ||
            v == 'kProfileMode') {
          out.add(at(f, isProd.start,
              En.protectionRulesIsprodIsSoReleaseBuildsRun(v: v),
              messageAr: Ar.protectionRulesIsprodIsSoReleaseBuildsRun(v: v)));
        }
      }
    }

    final appId = androidApplicationId(project);
    // Named first: Dart 3.0.0's compiler crashes on a pattern `for` whose
    // iterable contains a set literal.
    final androidConfigs = findCalls(project, {'AndroidConfig'});
    for (final (f, c) in androidConfigs) {
      final args = f.args(c.open);
      final pkg = f.namedArg(args, 'packageName');
      if (pkg != null) {
        final v = _constString(project, f, pkg.start, pkg.end);
        if (v != null && _placeholder(v)) {
          out.add(at(f, pkg.start,
              En.protectionRulesPackagenameLooksLikeAPlaceholderOr(v: v),
              messageAr:
                  Ar.protectionRulesPackagenameLooksLikeAPlaceholderOr(v: v)));
        } else if (v != null && appId != null && v != appId) {
          out.add(at(
              f,
              pkg.start,
              En.protectionRulesPackagenameDoesNotMatchApplicationid(
                  v: v, appId: appId),
              messageAr: Ar.protectionRulesPackagenameDoesNotMatchApplicationid(
                  v: v, appId: appId)));
        }
      }
      final hashes = f.namedArg(args, 'signingCertHashes');
      if (hashes == null) {
        out.add(at(f, c.nameIndex,
            En.protectionRulesAndroidconfigHasNoSigningcerthashes,
            messageAr: Ar.protectionRulesAndroidconfigHasNoSigningcerthashes));
      } else {
        final read = signingHashes(project, f, hashes);
        final hs = read.values;
        final isLiteralList = read.literal;
        if (isLiteralList && read.count == 0) {
          out.add(at(
              f, hashes.start, En.protectionRulesSigningcerthashesIsEmpty,
              messageAr: Ar.protectionRulesSigningcerthashesIsEmpty));
        }
        for (final h in hs) {
          if (_placeholder(h)) {
            out.add(at(f, hashes.start,
                En.protectionRulesSigningcerthashesContainsAPlaceholderOrTheDocumentationExample,
                messageAr: Ar
                    .protectionRulesSigningcerthashesContainsAPlaceholderOrTheDocumentationExample));
            break;
          }
          if (RegExp(r'^[0-9A-Fa-f:]{40,}$').hasMatch(h)) {
            out.add(at(f, hashes.start,
                En.protectionRulesASigningHashIsInHexFreeraspExpects,
                messageAr:
                    Ar.protectionRulesASigningHashIsInHexFreeraspExpects));
            break;
          }
        }
        if (isLiteralList && read.count == 1 && profile.resilience) {
          out.add(at(f, hashes.start,
              En.protectionRulesOnlyOneSigningHashIsConfiguredAppsOn,
              messageAr:
                  Ar.protectionRulesOnlyOneSigningHashIsConfiguredAppsOn));
        }
      }
    }

    final bundleIds = iosBundleIds(project);
    // Named first: Dart 3.0.0's compiler crashes on a pattern `for` whose
    // iterable contains a set literal.
    final iosConfigs = findCalls(project, {'IOSConfig', 'IosConfig'});
    for (final (f, c) in iosConfigs) {
      final args = f.args(c.open);
      final ids = f.namedArg(args, 'bundleIds') ?? f.namedArg(args, 'bundleId');
      if (ids != null) {
        for (final v in _constStrings(project, f, ids)) {
          if (_placeholder(v)) {
            out.add(at(f, ids.start,
                En.protectionRulesBundleidsContainsPlaceholder(v: v),
                messageAr:
                    Ar.protectionRulesBundleidsContainsPlaceholder(v: v)));
          } else if (bundleIds.isNotEmpty && !bundleIds.contains(v)) {
            out.add(at(
                f,
                ids.start,
                En.protectionRulesBundleIdIsNotOneOf(
                    v: v, value2: bundleIds.join(', ')),
                messageAr: Ar.protectionRulesBundleIdIsNotOneOf(
                    v: v, value2: bundleIds.join(', '))));
          }
        }
      }
      final team = f.namedArg(args, 'teamId');
      if (team != null) {
        final v = _constString(project, f, team.start, team.end);
        if (v != null && (_placeholder(v) || v.length != 10)) {
          out.add(at(f, team.start,
              En.protectionRulesTeamidIsNotAValid10Character(value1: v),
              messageAr:
                  Ar.protectionRulesTeamidIsNotAValid10Character(value1: v)));
        }
      }
    }
    return RuleCheck(out);
  }
}

class FreeRaspReactionRule extends Rule {
  const FreeRaspReactionRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-P04',
        title: Bilingual(En.protectionRulesThreatsAreDetectedButNothingHappens,
            Ar.protectionRulesThreatsAreDetectedButNothingHappens),
        description: Bilingual(
            En.protectionRulesDetectionWithoutReactionIsNotProtectionCallbacksThat,
            Ar.protectionRulesDetectionWithoutReactionIsNotProtectionCallbacksThat),
        fix: Bilingual(
            En.protectionRulesForOnprivilegedaccessOnhooksOnappintegrityAndOndebugBlockSensitive,
            Ar.protectionRulesForOnprivilegedaccessOnhooksOnappintegrityAndOndebugBlockSensitive),
        severity: Severity.medium,
        l2Severity: Severity.high,
        masvs: [
          'MASVS-RESILIENCE-1',
          'MASVS-RESILIENCE-2',
          'MASVS-RESILIENCE-4'
        ],
        maswe: ['MASWE-0051', 'MASWE-0058', 'MASWE-0064', 'MASWE-0065'],
        cwe: 'CWE-693',
        profiles: _all,
      );

  static const critical = [
    'onPrivilegedAccess',
    'onHooks',
    'onAppIntegrity',
    'onDebug'
  ];
  static const recommended = [
    'onSimulator',
    'onUnofficialStore',
    'onObfuscationIssues',
    'onDeviceBinding'
  ];

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    if (!project.usesPackage('freerasp')) return RuleCheck.notApplicable();
    final callbacks = findCalls(project, {'ThreatCallback'});
    if (callbacks.isEmpty) {
      return RuleCheck.notApplicable('No ThreatCallback (reported by AEG-P02)');
    }
    final out = <Finding>[];
    for (final (f, c) in callbacks) {
      final args = f.args(c.open);
      final names = args.map((a) => a.name).whereType<String>().toSet();
      final wanted = profile.resilience || profile.isL2
          ? [...critical, ...recommended]
          : critical;
      final missing = wanted.where((n) => !names.contains(n)).toList();
      if (missing.isNotEmpty) {
        out.add(at(
            f,
            c.nameIndex,
            En.protectionRulesThreatcallbackDoesNotHandle(
                value1: missing.join(', ')),
            messageAr: Ar.protectionRulesThreatcallbackDoesNotHandle(
                value1: missing.join(', '))));
      }
      final trivial = <String>[];
      for (final a in args) {
        if (a.name == null || !critical.contains(a.name)) continue;
        if (isTrivialReaction(project, f, a) == true) trivial.add(a.name!);
      }
      if (trivial.isNotEmpty) {
        out.add(at(
            f,
            c.nameIndex,
            En.protectionRulesTheseCallbacksOnlyLogOrDoNothing(
                value1: trivial.join(', ')),
            messageAr: Ar.protectionRulesTheseCallbacksOnlyLogOrDoNothing(
                value1: trivial.join(', '))));
      }
    }
    return RuleCheck(out);
  }
}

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
    final re = RegExp(r'flutter\s+build\s+(apk|appbundle|aab|ipa|ios)\b[^\n]*');
    final out = <Finding>[];
    var found = false;
    for (final s in project.buildScripts) {
      // Join shell line continuations so flags on the next line count.
      final text = s.text.replaceAll(RegExp(r'\\\r?\n\s*'), ' ');
      for (final m in re.allMatches(text)) {
        found = true;
        if (!m.group(0)!.contains('--obfuscate')) {
          final head = m.group(0)!;
          final key = head.length > 18 ? head.substring(0, 18) : head;
          final line = lineOfFirst(s.text, key) ?? lineAt(text, m.start);
          out.add(inFile(
              s.path,
              line,
              En.protectionRulesHasNoObfuscate(
                  value1: shorten(m.group(0)!.trim(), 70)),
              messageAr: Ar.protectionRulesHasNoObfuscate(
                  value1: shorten(m.group(0)!.trim(), 70))));
        }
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
  RaspPresenceRule(),
  FreeRaspWiringRule(),
  FreeRaspConfigRule(),
  FreeRaspReactionRule(),
  AppCheckMissingRule(),
  AppCheckDebugProviderRule(),
  PinningRule(),
  LocalAuthRule(),
  ScreenProtectionRule(),
  ObfuscationBuildRule(),
];
