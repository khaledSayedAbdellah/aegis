/// Rules about third-party packages.
library;

import '../l10n/messages.g.dart';

import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;

import '../model.dart';
import '../project.dart';
import '../project/native_dependencies.dart';
import '../project/package_hosts.dart';
import '../project/package_roots.dart';
import '../security/evidence.dart';
import 'rule.dart';

const _all = {MasProfile.l1, MasProfile.l2, MasProfile.r};

class VulnerableDependencyRule extends Rule {
  const VulnerableDependencyRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-C01',
        title: Bilingual(En.dependencyRulesDependencyWithKnownVulnerabilities,
            Ar.dependencyRulesDependencyWithKnownVulnerabilities),
        description: Bilingual(
            En.dependencyRulesALockedPackageVersionHasAPublishedAdvisory,
            Ar.dependencyRulesALockedPackageVersionHasAPublishedAdvisory),
        fix: Bilingual(En.dependencyRulesUpgradeThePackageToAFixedVersionDart,
            Ar.dependencyRulesUpgradeThePackageToAFixedVersionDart),
        severity: Severity.high,
        masvs: ['MASVS-CODE-3'],
        maswe: ['MASWE-0044'],
        cwe: 'CWE-1395',
        profiles: _all,
      );

  @override
  Future<RuleCheck> check(Project project, ProfileSet profile) async {
    if (project.offline) {
      return RuleCheck.notApplicable('Skipped (--offline)');
    }
    final lockIssue = project.lockIssue;
    final pub = lockIssue != null
        ? const <LockedPackage>[]
        : project.locked.values
            .where((p) => p.source == 'hosted' && p.version.isNotEmpty)
            .toList();
    // Pub first, as before.
    final all = [
      for (final p in pub)
        NativeDependency('Pub', p.name, p.version, 'pubspec.lock',
            host: pubHost(project, p.name)),
      ...await _nativeDependencies(project),
    ];
    // Only public packages: OSV knows nothing about a company's own, and
    // their names are nobody else's business.
    final queries = <NativeDependency>[];
    final private = <NativeDependency>[];
    for (final d in all) {
      (!project.config.isPrivatePackage(d.name) &&
                  isPublicHost(project, d.ecosystem, d.host)
              ? queries
              : private)
          .add(d);
    }
    final privateNote = _privateNotChecked(project, private);
    if (queries.isEmpty) {
      if (lockIssue != null) {
        return RuleCheck.incompleteLocalized(lockIssue, project.lockIssueAr);
      }
      return privateNote == null
          ? RuleCheck.notApplicable('No locked hosted dependencies')
          : RuleCheck.evidenceOnly(privateNote.en, privateNote.ar);
    }
    final vulnerable = <(NativeDependency, List<String>)>[];

    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 10);
    final out = <Finding>[];
    try {
      for (var i = 0; i < queries.length; i += 500) {
        final batch =
            queries.sublist(i, (i + 500).clamp(0, queries.length).toInt());
        final body = jsonEncode({
          'queries': [
            for (final q in batch)
              {
                'package': {'name': q.name, 'ecosystem': q.ecosystem},
                'version': q.version,
              }
          ]
        });
        final req = await client
            .postUrl(Uri.parse('https://api.osv.dev/v1/querybatch'))
            .timeout(const Duration(seconds: 15));
        req.headers.contentType = ContentType.json;
        req.write(body);
        final res = await req.close().timeout(const Duration(seconds: 20));
        final text = await res
            .transform(utf8.decoder)
            .join()
            .timeout(const Duration(seconds: 20));
        if (res.statusCode != 200) {
          return RuleCheck.incompleteLocalized(
              En.osvStatus(status: res.statusCode),
              Ar.osvStatus(status: res.statusCode),
              out);
        }
        final json = jsonDecode(text);
        final results = json is Map ? json['results'] : null;
        if (results is! List || results.length != batch.length) {
          return RuleCheck.incompleteLocalized(
              En.osvBatchInvalid, Ar.osvBatchInvalid, out);
        }
        for (var k = 0; k < results.length && k < batch.length; k++) {
          final r = results[k];
          if (r is! Map || r['vulns'] != null && r['vulns'] is! List) {
            return RuleCheck.incompleteLocalized(
                En.osvPackageInvalid, Ar.osvPackageInvalid, out);
          }
          final vulns = r['vulns'] as List?;
          if (vulns == null || vulns.isEmpty) continue;
          final ids = vulns
              .map((v) => v is Map ? v['id']?.toString() : null)
              .whereType<String>()
              .toList();
          if (ids.isEmpty) {
            return RuleCheck.incompleteLocalized(
                En.osvAdvisoryInvalid, Ar.osvAdvisoryInvalid, out);
          }
          vulnerable.add((batch[k], ids));
        }
      }
      final severities = await _advisorySeverities(client, [
        for (final (d, ids) in vulnerable)
          if (!d.buildOnly) ...ids
      ]);
      var buildOnly = 0;
      String? buildOnlyFile;
      for (final (d, ids) in vulnerable) {
        if (d.buildOnly) {
          buildOnly++;
          buildOnlyFile ??= d.file;
        }
        // Pub keeps its original message, so existing baselines match.
        final label =
            d.ecosystem == 'Pub' ? d.name : '${d.ecosystem} ${d.name}';
        out.add(inFile(d.file, d.line,
            '$label ${d.version}: ${ids.join(', ')} (https://osv.dev/vulnerability/${ids.first})',
            messageAr: '$label ${d.version} عليها: ${ids.join(', ')}',
            snippet: d.snippet,
            severity: dependencySeverity(
                buildOnly: d.buildOnly,
                advisories: [for (final id in ids) severities[id]])));
      }
      if (buildOnly > 0) {
        project.securityEvidence.add(SecurityEvidence(
            meta.id,
            buildOnlyFile!,
            Bilingual(En.buildOnlyAdvisories(count: buildOnly),
                Ar.buildOnlyAdvisories(count: buildOnly)),
            status: 'facts',
            data: {'buildOnly': buildOnly}));
      }
    } on Object catch (e) {
      return RuleCheck.incompleteLocalized(
          En.osvLookupFailed(error: e), Ar.osvLookupFailed(error: e), out);
    } finally {
      client.close(force: true);
    }
    _notChecked(project);
    if (lockIssue != null) {
      return RuleCheck.incompleteLocalized(lockIssue, project.lockIssueAr, out);
    }
    return RuleCheck(out);
  }

  /// Maven, npm and Swift Package Manager versions of the app and of the
  /// Android code of its Flutter plugins.
  static Future<List<NativeDependency>> _nativeDependencies(
      Project project) async {
    final files = dependencyFiles(project.root)
        .where((f) => !project.config.isExcluded(f.$1))
        .toList();
    if (project.locked.isNotEmpty) {
      final roots = await resolvePackageRoots(
          project.root, project.locked.keys.toSet(),
          pubGet: project.pubGet, offline: project.offline);
      for (final e in roots.roots.entries) {
        for (final name in const ['build.gradle', 'build.gradle.kts']) {
          final f = File(p.join(e.value, 'android', name));
          if (!f.existsSync()) continue;
          try {
            files.add(('package:${e.key}/android/$name', f.readAsStringSync()));
          } catch (_) {}
        }
      }
    }
    return parseNativeDependencies(files);
  }

  /// The severity of each advisory in [ids], from its OSV record; an
  /// advisory whose record cannot be read is left out.
  static Future<Map<String, Severity>> _advisorySeverities(
      HttpClient client, List<String> ids) async {
    final out = <String, Severity>{};
    final unique = ids.toSet().toList();
    for (var i = 0; i < unique.length; i += 8) {
      await Future.wait([
        for (final id in unique.skip(i).take(8))
          () async {
            try {
              final req = await client
                  .getUrl(Uri.https(
                      'api.osv.dev', '/v1/vulns/${Uri.encodeComponent(id)}'))
                  .timeout(const Duration(seconds: 15));
              final res =
                  await req.close().timeout(const Duration(seconds: 20));
              final text = await res
                  .transform(utf8.decoder)
                  .join()
                  .timeout(const Duration(seconds: 20));
              if (res.statusCode != 200) return;
              final severity = advisorySeverity(jsonDecode(text));
              if (severity != null) out[id] = severity;
            } on Object {
              // Unknown: the finding keeps the rule's severity.
            }
          }(),
      ]);
    }
    return out;
  }

  /// Says how many dependencies were not looked up because they are private,
  /// and returns what it says; null when there are none.
  Bilingual? _privateNotChecked(
      Project project, List<NativeDependency> private) {
    final listed = <NativeDependency>[];
    final byHost = <NativeDependency>[];
    for (final d in private) {
      (project.config.isPrivatePackage(d.name) ? listed : byHost).add(d);
    }
    final hosts = ({for (final d in byHost) d.host!}.toList()..sort());
    final names = hosts.join(', ');
    final notes = <Bilingual>[];
    void add(List<NativeDependency> packages, Bilingual note,
        Map<String, Object?> data) {
      if (packages.isEmpty) return;
      notes.add(note);
      project.securityEvidence.add(SecurityEvidence(
          meta.id, packages.first.file, note,
          status: 'facts',
          data: {'privatePackages': packages.length, ...data}));
    }

    add(
        byHost,
        Bilingual(En.privateHostsNotChecked(count: byHost.length, hosts: names),
            Ar.privateHostsNotChecked(count: byHost.length, hosts: names)),
        {'hosts': hosts});
    add(
        listed,
        Bilingual(En.privatePackagesNotChecked(count: listed.length),
            Ar.privatePackagesNotChecked(count: listed.length)),
        const {});
    if (notes.isEmpty) return null;
    return Bilingual(
        notes.map((n) => n.en).join(' '), notes.map((n) => n.ar).join(' '));
  }

  /// CocoaPods has no OSV data: say so instead of passing silently.
  void _notChecked(Project project) {
    for (final path in const [
      'ios/Podfile.lock',
      'Podfile.lock',
      'macos/Podfile.lock'
    ]) {
      if (!File(project.abs(path)).existsSync()) continue;
      project.securityEvidence.add(SecurityEvidence(
          meta.id, path, const Bilingual(En.podsNotChecked, Ar.podsNotChecked),
          status: 'facts', data: const {'ecosystem': 'CocoaPods'}));
      return;
    }
  }
}

class UnpinnedDependencyRule extends Rule {
  const UnpinnedDependencyRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-C02',
        title: Bilingual(En.dependencyRulesUnpinnedOrOverriddenDependencies,
            Ar.dependencyRulesUnpinnedOrOverriddenDependencies),
        description: Bilingual(
            En.dependencyRulesGitDependenciesWithoutARefFollowWhateverIs,
            Ar.dependencyRulesGitDependenciesWithoutARefFollowWhateverIs),
        fix: Bilingual(En.dependencyRulesPinGitDependenciesToACommitRefSha,
            Ar.dependencyRulesPinGitDependenciesToACommitRefSha),
        severity: Severity.low,
        masvs: ['MASVS-CODE-3'],
        maswe: ['MASWE-0044'],
        cwe: 'CWE-1357',
        profiles: _all,
      );

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    final out = <Finding>[];
    project.dependencies.forEach((name, spec) {
      if (spec is Map && spec['git'] != null) {
        final git = spec['git'];
        final ref = git is Map ? git['ref'] : null;
        if (ref == null ||
            RegExp(r'^(main|master|develop|dev)$').hasMatch(ref.toString())) {
          out.add(inFile('pubspec.yaml', null,
              En.dependencyRulesIsAGitDependencyWithoutAPinned(name: name),
              messageAr: Ar.dependencyRulesIsAGitDependencyWithoutAPinned(
                  name: name)));
        }
      }
    });
    for (final name in project.dependencyOverrides.keys) {
      out.add(inFile('pubspec.yaml', null,
          En.dependencyRulesIsOverriddenInDependencyOverrides(name: name),
          messageAr:
              Ar.dependencyRulesIsOverriddenInDependencyOverrides(name: name)));
    }
    return RuleCheck(out);
  }
}

/// The severity an OSV record gives its advisory: GitHub's rating in
/// `database_specific.severity`. Null when the record has none.
Severity? advisorySeverity(Object? record) {
  if (record is! Map) return null;
  final specific = record['database_specific'];
  final rating = specific is Map ? specific['severity'] : null;
  return switch (rating?.toString().toUpperCase()) {
    'CRITICAL' => Severity.critical,
    'HIGH' => Severity.high,
    'MODERATE' || 'MEDIUM' => Severity.medium,
    'LOW' => Severity.low,
    _ => null,
  };
}

/// The severity of one vulnerable dependency. A library used only to build
/// the app is low: its advisories are about the build machine, not the app.
/// Otherwise the worst of its advisories, never above the rule's high (an
/// advisory shows a vulnerable version, not that the app reaches the flaw);
/// an advisory without a rating counts as high.
Severity dependencySeverity(
    {required bool buildOnly, required List<Severity?> advisories}) {
  if (buildOnly) return Severity.low;
  var worst = Severity.low;
  for (final a in advisories) {
    final s = a == null || a > Severity.high ? Severity.high : a;
    if (s > worst) worst = s;
  }
  return worst;
}

const dependencyRules = <Rule>[
  VulnerableDependencyRule(),
  UnpinnedDependencyRule(),
];
