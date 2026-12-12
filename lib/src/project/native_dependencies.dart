/// Native dependency versions of a project, for OSV lookups: Maven (Gradle
/// files, version catalogs, Gradle lock files), npm (package-lock.json,
/// yarn.lock) and Swift Package Manager (Package.resolved).
library;

import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:yaml/yaml.dart';

import '../util.dart' show stripCComments;
import 'native_files.dart' show nativeIgnoredDirectories;

class NativeDependency {
  NativeDependency(this.ecosystem, this.name, this.version, this.file,
      {this.buildOnly = false, this.line, this.snippet, this.host});

  /// OSV ecosystem: `Maven`, `npm` or `SwiftURL`.
  final String ecosystem;
  final String name;
  final String version;

  /// Where it was found, relative to the project.
  final String file;

  /// Used only to build the app, never packaged in it: the Gradle
  /// `buildscript` classpath (Gradle and Kotlin plugins), annotation
  /// processors (`kapt`, `ksp`), `compileOnly` libraries, and npm packages
  /// that package-lock.json marks `"dev": true`.
  final bool buildOnly;

  /// Line of the declaration in [file], when it is a Gradle build file.
  final int? line;

  /// The declaration itself, when it is a Gradle build file.
  final String? snippet;

  /// The host the package was downloaded from, as its lock file records it.
  /// Null when the file doesn't say, as in Gradle files.
  final String? host;
}

/// Gradle configurations whose libraries never reach the app.
const _buildOnlyConfigurations = {'classpath', 'kapt', 'ksp', 'compileOnly'};

/// Exact versions only: ranges, `+`, variables and snapshots are skipped.
final _exact = RegExp(r'^\d+(?:\.\d+)*(?:[-.][\w.]+)?$');

bool _isExact(String v) =>
    _exact.hasMatch(v) &&
    !v.contains('+') &&
    !v.toUpperCase().contains('SNAPSHOT');

const _versionFiles = {
  'build.gradle',
  'build.gradle.kts',
  'libs.versions.toml',
  'gradle.lockfile',
  'package-lock.json',
  'yarn.lock',
  '.yarnrc.yml',
  'Package.resolved',
  'gradle.properties',
};

/// Files named for dependencies under [root] (within six folders), as
/// (relative path, text). [names] defaults to the files that pin versions.
List<(String, String)> dependencyFiles(String root,
    {Set<String> names = _versionFiles}) {
  final out = <(String, String)>[];
  var visited = 0;
  void visit(Directory dir, int depth) {
    final List<FileSystemEntity> entries;
    try {
      entries = dir.listSync(followLinks: false)
        ..sort((a, b) => a.path.compareTo(b.path));
    } on FileSystemException {
      return;
    }
    for (final e in entries) {
      if (++visited > 20000) return;
      final name = p.basename(e.path);
      if (e is File && names.contains(name)) {
        try {
          if (e.lengthSync() > 8 * 1024 * 1024) continue;
          out.add((
            p.relative(e.path, from: root).replaceAll(r'\', '/'),
            e.readAsStringSync()
          ));
        } catch (_) {}
      } else if (e is Directory &&
          depth < 6 &&
          !nativeIgnoredDirectories.contains(name) &&
          !const {'node_modules', 'Pods', 'build', '.dart_tool', 'DerivedData'}
              .contains(name)) {
        visit(e, depth + 1);
      }
    }
  }

  visit(Directory(root), 0);
  return out;
}

/// The dependencies declared in [sources] (from [dependencyFiles]).
List<NativeDependency> parseNativeDependencies(List<(String, String)> sources) {
  // A commented-out dependency isn't one. The text keeps its length, so
  // offsets are those of the file.
  final files = [
    for (final (file, text) in sources)
      (
        file,
        p.basename(file).startsWith('build.gradle')
            ? stripCComments(text)
            : text
      )
  ];
  final out = <NativeDependency>[];
  final seen = <String, int>{};
  void add(String ecosystem, String name, String version, String file,
      {bool buildOnly = false, int? line, String? snippet, String? host}) {
    if (name.isEmpty || !_isExact(version)) return;
    final d = NativeDependency(ecosystem, name, version, file,
        buildOnly: buildOnly, line: line, snippet: snippet, host: host);
    final key = '$ecosystem|$name|$version';
    final at = seen[key];
    if (at == null) {
      seen[key] = out.length;
      out.add(d);
    } else if (out[at].buildOnly && !buildOnly) {
      // The same version is also shipped: that is the one that matters.
      out[at] = d;
    }
  }

  // Version variables of the Gradle build: `def okhttpVersion = '4.9.0'`,
  // `val okhttp = "4.9.0"`, `ext { okhttp_version = '4.9.0' }`,
  // `okhttpVersion=4.9.0` in gradle.properties.
  final variables = <String, String>{};
  for (final (file, text) in files) {
    final name = p.basename(file);
    if (name == 'gradle.properties') {
      for (final m
          in RegExp(r'^\s*([\w.]+)\s*=\s*(\d[\w.\-]*)\s*$', multiLine: true)
              .allMatches(text)) {
        variables[m[1]!.split('.').last] = m[2]!;
      }
    } else if (name.startsWith('build.gradle')) {
      for (final m in RegExp(
              r'''(?:^|[\s.;{])(\w+)\s*=\s*["'](\d[\w.\-]*)["']''',
              multiLine: true)
          .allMatches(text)) {
        variables[m[1]!] = m[2]!;
      }
    }
  }

  for (final (i, (file, text)) in files.indexed) {
    final name = p.basename(file);
    switch (name) {
      case 'build.gradle' || 'build.gradle.kts':
        for (final m in RegExp(
                r'''\b(implementation|api|compileOnly|runtimeOnly|kapt|ksp|classpath|releaseImplementation|platform)\s*\(?\s*["']([\w.\-]+):([\w.\-]+):([^"'\s]+)["']''')
            .allMatches(text)) {
          var version = m[4]!;
          // `$okhttpVersion`, `${okhttp_version}`, `${rootProject.ext.okhttp}`.
          final ref =
              RegExp(r'^\$\{?(?:[\w]+\.)*(\w+)\}?$').firstMatch(version);
          if (ref != null) version = variables[ref[1]!] ?? '';
          final start = text.lastIndexOf('\n', m.start) + 1;
          final end = text.indexOf('\n', m.end);
          final declaration = sources[i]
              .$2
              .substring(start, end < 0 ? text.length : end)
              .trim();
          add('Maven', '${m[2]}:${m[3]}', version, file,
              buildOnly: _buildOnlyConfigurations.contains(m[1]),
              line: '\n'.allMatches(text.substring(0, m.start)).length + 1,
              snippet: declaration.length > 140
                  ? '${declaration.substring(0, 137)}...'
                  : declaration);
        }
      case 'gradle.lockfile':
        for (final m
            in RegExp(r'^([\w.\-]+):([\w.\-]+):([\w.\-]+)=', multiLine: true)
                .allMatches(text)) {
          add('Maven', '${m[1]}:${m[2]}', m[3]!, file);
        }
      case 'libs.versions.toml':
        _catalog(text).forEach((module, version) {
          add('Maven', module, version, file);
        });
      case 'package-lock.json':
        for (final d in _packageLock(text)) {
          add('npm', d.name, d.version, file, buildOnly: d.dev, host: d.host);
        }
      case 'yarn.lock':
        final rc = p.posix.join(p.posix.dirname(file), '.yarnrc.yml');
        final registries = _yarnRegistries([
          for (final (f, t) in files)
            if (p.posix.normalize(f) == p.posix.normalize(rc)) t
        ].firstOrNull);
        for (final d in _yarnLock(text)) {
          add('npm', d.name, d.version, file,
              host: d.host ??
                  registries[d.name.split('/').first] ??
                  registries['']);
        }
      case 'Package.resolved':
        _packageResolved(text).forEach(
            (n, v) => add('SwiftURL', n, v, file, host: n.split('/').first));
    }
  }
  return _withoutOverriddenPluginVersions(out);
}

/// Gradle ships one version of a library: the highest one asked for. So when
/// the Flutter app's own Gradle files (under `android/`) ask for a library a
/// plugin also uses, at a higher version, the plugin's lower version never
/// reaches the app and is not looked up.
List<NativeDependency> _withoutOverriddenPluginVersions(
    List<NativeDependency> deps) {
  bool shipped(NativeDependency d) =>
      d.ecosystem == 'Maven' &&
      !d.buildOnly &&
      p.basename(d.file).startsWith('build.gradle');
  final appVersion = <String, String>{};
  for (final d in deps) {
    if (!shipped(d) || !d.file.startsWith('android/')) continue;
    final current = appVersion[d.name];
    if (current == null || compareVersions(d.version, current) > 0) {
      appVersion[d.name] = d.version;
    }
  }
  if (appVersion.isEmpty) return deps;
  return [
    for (final d in deps)
      if (!(shipped(d) &&
          d.file.startsWith('package:') &&
          appVersion[d.name] != null &&
          compareVersions(d.version, appVersion[d.name]!) < 0))
        d
  ];
}

/// Compares Maven-style versions part by part: `33.5.0-android` <
/// `33.7.2-android`, `1.10` > `1.9`. Numbers sort before words.
int compareVersions(String a, String b) {
  final pa = a.split(RegExp(r'[.\-]'));
  final pb = b.split(RegExp(r'[.\-]'));
  for (var i = 0; i < pa.length || i < pb.length; i++) {
    // A missing part is 0: `1.10` == `1.10.0`.
    final xa = i < pa.length ? pa[i] : '0';
    final xb = i < pb.length ? pb[i] : '0';
    final na = int.tryParse(xa);
    final nb = int.tryParse(xb);
    final c = na != null && nb != null
        ? na.compareTo(nb)
        : na != null
            ? -1
            : nb != null
                ? 1
                : xa.compareTo(xb);
    if (c != 0) return c;
  }
  return 0;
}

/// `[libraries]` of a Gradle version catalog, with `version.ref` resolved.
Map<String, String> _catalog(String text) {
  final versions = <String, String>{};
  final out = <String, String>{};
  var section = '';
  for (final raw in text.split('\n')) {
    final line = raw.split('#').first.trim();
    final header = RegExp(r'^\[(\w+)\]$').firstMatch(line);
    if (header != null) {
      section = header[1]!;
      continue;
    }
    final kv = RegExp(r'^([\w.\-]+)\s*=\s*(.+)$').firstMatch(line);
    if (kv == null) continue;
    final value = kv[2]!;
    if (section == 'versions') {
      final s = RegExp(r'^"([^"]+)"$').firstMatch(value);
      if (s != null) versions[kv[1]!] = s[1]!;
    } else if (section == 'libraries') {
      final plain =
          RegExp(r'^"([\w.\-]+):([\w.\-]+):([\w.\-]+)"$').firstMatch(value);
      if (plain != null) {
        out['${plain[1]}:${plain[2]}'] = plain[3]!;
        continue;
      }
      final module =
          RegExp(r'module\s*=\s*"([\w.\-]+:[\w.\-]+)"').firstMatch(value)?[1] ??
              (() {
                final g =
                    RegExp(r'group\s*=\s*"([\w.\-]+)"').firstMatch(value)?[1];
                final n =
                    RegExp(r'\bname\s*=\s*"([\w.\-]+)"').firstMatch(value)?[1];
                return g == null || n == null ? null : '$g:$n';
              })();
      if (module == null) continue;
      final version = RegExp(r'version\s*=\s*"([^"]+)"')
              .firstMatch(value)?[1] ??
          versions[
              RegExp(r'version\.ref\s*=\s*"([\w.\-]+)"').firstMatch(value)?[1]];
      if (version != null) out[module] = version;
    }
  }
  return out;
}

/// One installed npm package. An app can hold several versions of the same
/// package, so these are lists, not maps by name.
typedef _NpmPackage = ({String name, String version, bool dev, String? host});

/// The host of a lock file's download [url]: `registry.npmjs.org`, or the
/// git host of `git+ssh://git@github.com/...`. Null without one.
String? _hostOf(Object? url) {
  if (url is! String || url.isEmpty) return null;
  if (url.startsWith('file:')) return 'local file';
  final host = Uri.tryParse(url)?.host;
  return host == null || host.isEmpty ? null : host.toLowerCase();
}

List<_NpmPackage> _packageLock(String text) {
  final out = <_NpmPackage>[];
  Object? json;
  try {
    json = jsonDecode(text);
  } catch (_) {
    return out;
  }
  if (json is! Map) return out;
  void add(String name, Map<Object?, Object?> value) {
    final version = value['version'];
    if (version is! String) return;
    // `"my-lodash": "npm:lodash@4.17.21"` installs lodash under another name.
    final alias = RegExp(r'^npm:(@?[^@]+)@(.+)$').firstMatch(version);
    final real = value['name'];
    out.add((
      name: alias?[1] ?? (real is String ? real : name),
      version: alias?[2] ?? version,
      dev: value['dev'] == true,
      host: _hostOf(value['resolved']),
    ));
  }

  final packages = json['packages'];
  if (packages is Map) {
    packages.forEach((key, value) {
      final k = key.toString();
      final i = k.lastIndexOf('node_modules/');
      if (i < 0 || value is! Map) return;
      add(k.substring(i + 'node_modules/'.length), value);
    });
    return out;
  }
  void visit(Object? deps) {
    if (deps is! Map) return;
    deps.forEach((name, value) {
      if (value is! Map) return;
      add(name.toString(), value);
      visit(value['dependencies']);
    });
  }

  visit(json['dependencies']);
  return out;
}

/// Reads yarn.lock, classic and Berry. It doesn't say which packages are
/// only for development, so none is marked so.
List<_NpmPackage> _yarnLock(String text) {
  final out = <_NpmPackage>[];
  String? name, version, host;
  void flush() {
    if (name != null && version != null) {
      out.add((name: name!, version: version!, dev: false, host: host));
    }
    name = version = host = null;
  }

  for (final line in const LineSplitter().convert(text)) {
    if (line.isEmpty || line.startsWith('#')) continue;
    if (!line.startsWith(' ')) {
      flush();
      if (line.trimRight().endsWith(':')) name = _yarnName(line);
      continue;
    }
    final field = RegExp(r'^  (version|resolved|resolution):?\s+"?([^"\s]+)"?')
        .firstMatch(line);
    switch (field?[1]) {
      case 'version':
        version = field![2];
      case 'resolved':
        host = _hostOf(field![2]);
      case 'resolution':
        final url =
            RegExp(r'__archiveUrl=([^&\s]+)').firstMatch(field![2]!)?[1];
        if (url != null) host = _hostOf(Uri.decodeComponent(url));
    }
  }
  flush();
  return out;
}

/// The package of a yarn.lock entry such as `"lodash@^4.0.0", lodash@^4.1.0:`
/// or `"lodash@npm:^4.0.0":`. Null for the project's own workspaces.
String? _yarnName(String header) {
  final spec = header.split(',').first.trim().replaceAll('"', '');
  final m = RegExp(r'^(@?[^@]+)@(.*)$').firstMatch(spec);
  if (m == null) return null;
  final range = m[2]!;
  if (RegExp(r'^(?:workspace|link|portal):').hasMatch(range)) return null;
  return RegExp(r'^npm:(@?[^@]+)@').firstMatch(range)?[1] ?? m[1];
}

/// The registry hosts of a `.yarnrc.yml`: by scope (`@acme`), and the
/// default one under the empty key.
Map<String, String> _yarnRegistries(String? text) {
  final out = <String, String>{};
  if (text == null) return out;
  Object? doc;
  try {
    doc = loadYaml(text);
  } catch (_) {
    return out;
  }
  if (doc is! Map) return out;
  void add(String scope, Object? server) {
    if (_hostOf(server) case final host?) out[scope] = host;
  }

  add('', doc['npmRegistryServer']);
  final scopes = doc['npmScopes'];
  if (scopes is Map) {
    scopes.forEach((scope, value) {
      if (value is Map) add('@$scope', value['npmRegistryServer']);
    });
  }
  return out;
}

Map<String, String> _packageResolved(String text) {
  final out = <String, String>{};
  Object? json;
  try {
    json = jsonDecode(text);
  } catch (_) {
    return out;
  }
  if (json is! Map) return out;
  final pins =
      json['pins'] ?? (json['object'] is Map ? json['object']['pins'] : null);
  if (pins is! List) return out;
  for (final pin in pins) {
    if (pin is! Map) continue;
    final url = (pin['location'] ?? pin['repositoryURL'])?.toString();
    final state = pin['state'];
    final version = state is Map ? state['version']?.toString() : null;
    if (url == null || version == null) continue;
    final name = url
        .replaceFirst(RegExp(r'^[a-z+]+://'), '')
        .replaceFirstMapped(RegExp(r'^git@([^:]+):'), (m) => '${m[1]}/')
        .replaceFirst(RegExp(r'\.git$'), '')
        .replaceFirst(RegExp(r'/+$'), '');
    out[name] = version;
  }
  return out;
}
