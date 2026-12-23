/// Loads everything the rules need from a Flutter project on disk.
library;

import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:xml/xml.dart';
import 'package:yaml/yaml.dart';

import 'binary/apk.dart';
import 'binary/ipa.dart';
import 'binary/ios_signature.dart';
import 'config.dart';
import 'security/evidence.dart';
import 'security/android_references.dart';
import 'security/runtime_security.dart';
import 'l10n/messages.g.dart';
import 'dart_scanner.dart';
import 'plist.dart';
import 'probe/probe_model.dart';
import 'project/native_files.dart';
import 'util.dart';

const androidNs = 'http://schemas.android.com/apk/res/android';

/// The text of a Dart file as the compiler reads it: bytes that are not UTF-8
/// (an `é` saved as Latin-1) become U+FFFD and everything around them counts.
/// Such a file compiles and ships with the app, so rules must see it.
///
/// Throws for a file that can't be opened and for UTF-16, which the compiler
/// rejects as well.
String readDartSource(File file) {
  final bytes = file.readAsBytesSync();
  if (bytes.length >= 2 &&
      (bytes[0] == 0xFF && bytes[1] == 0xFE ||
          bytes[0] == 0xFE && bytes[1] == 0xFF)) {
    throw FormatException('Dart files must be UTF-8, not UTF-16', file.path);
  }
  return utf8.decode(bytes, allowMalformed: true);
}

/// A text file of the project, relative path + content.
class ProjectFile {
  ProjectFile(this.path, this.text);
  final String path;
  final String text;
}

class LockedPackage {
  LockedPackage(this.name, this.version, this.source, {this.url});
  final String name;
  final String version;

  /// `hosted`, `git`, `path` or `sdk`.
  final String source;

  /// The pub server (hosted) or repository (git) it comes from, if recorded.
  final String? url;
}

class Project {
  Project._(this.root, this.config);

  /// Absolute project root.
  final String root;
  final AegisConfig config;

  /// When true, rules must not use the network (OSV lookups are skipped).
  bool offline = false;

  /// When true, a rule may run `pub get` to locate the dependencies' files.
  bool pubGet = false;
  final List<SecurityEvidence> securityEvidence = [];

  /// False when only a compiled binary is audited (no pubspec.yaml).
  bool hasSource = true;
  bool nativeOnly = false;
  bool _nativeAndroid = false;
  bool _nativeIos = false;
  final List<Project> nativeContexts = [];
  final List<String> nativeSourceIssues = [];
  final List<ProjectFile> sharedNativeSources = [];
  final List<ProjectFile> scriptSources = [];
  final Set<String> sourceFrameworks = {};
  final List<String> unsupportedSources = [];

  /// Files of a Flutter project's `windows/` and `linux/` runners: those
  /// platforms are outside the mobile audit.
  final List<String> desktopSources = [];
  Iterable<ProjectFile> get nativeSources =>
      [...androidNativeSources, ...iosNativeSources, ...sharedNativeSources];
  final Map<String, ProjectFile?> _nativeReadCache = {};
  int _nativeBytes = 0;
  String androidResourceDir = 'android/app/src/main/res';
  String androidSourceRoot = 'android';

  /// The release APK to audit alongside the source, if any.
  ApkContext? apk;
  late final AndroidReferences? nativeAndroidReferences =
      apk == null ? null : AndroidReferences(apk!);
  IpaContext? ipa;
  IosSignature? iosSignature;

  /// The resilience probe's outcome when this run tried it (rules AEG-R01..R04).
  ProbeOutcome? probe;
  RuntimeSecurityResult? runtimeSecurity;

  late final String name;
  Map<dynamic, dynamic> pubspec = {};

  /// Direct dependency name -> raw yaml spec.
  final Map<String, Object?> dependencies = {};
  final Map<String, Object?> devDependencies = {};
  final Map<String, Object?> dependencyOverrides = {};
  final Map<String, LockedPackage> locked = {};
  String? lockIssue;
  String? lockIssueAr;
  final List<String> assets = [];

  final List<DartFile> dartFiles = [];

  /// Generated Dart files (`*.g.dart`, `*.freezed.dart`, protobuf...). Code
  /// rules skip them, but generators such as `envied` write secrets into
  /// them, so the secret rules read them. Parsed on first use.
  late final List<DartFile> generatedDartFiles = [
    for (final r in _generatedPaths..sort())
      if (_tryDart(r, File(p.join(root, r))) case final f?) f
  ];
  final List<String> _generatedPaths = [];

  /// Dart files no rule has seen because they can't be read. AEG-S01 lists
  /// them and leaves the audit incomplete. Kept apart from
  /// [nativeSourceIssues], which also takes the native rules' verdict away.
  final List<String> unreadableDartFiles = [];

  DartFile? _tryDart(String path, File file) {
    try {
      return DartFile(path, readDartSource(file));
    } catch (_) {
      unreadableDartFiles.add(path);
      return null;
    }
  }

  /// First-party packages (git and path dependencies) whose Dart code was
  /// scanned together with the app. Their files are named `package:<name>/...`.
  final List<String> scannedPackages = [];

  // Android
  ProjectFile? androidManifest;
  XmlDocument? androidManifestXml;
  ProjectFile? appGradle;
  String? networkSecurityConfigReference;
  ProjectFile? networkSecurityConfig;
  XmlDocument? networkSecurityConfigXml;
  final List<ProjectFile> androidNativeSources = [];

  // iOS
  ProjectFile? infoPlist;
  Map<String, Object?>? infoPlistData;
  final Map<String, Map<String, Object?>> entitlements = {};
  final List<ProjectFile> iosNativeSources = [];

  /// CI / build scripts that may contain `flutter build` commands.
  final List<ProjectFile> buildScripts = [];

  /// Lines of `.gitignore` files (root, android/, ios/).
  final List<String> gitignore = [];

  bool get hasAndroid => nativeOnly
      ? _nativeAndroid
      : Directory(p.join(root, 'android')).existsSync();
  bool get hasIos =>
      nativeOnly ? _nativeIos : Directory(p.join(root, 'ios')).existsSync();

  /// A plugin package: its `android/` folder is a library without `app/`.
  bool get isFlutterPlugin {
    final flutter = pubspec['flutter'];
    return flutter is Map &&
        flutter['plugin'] != null &&
        !Directory(p.join(root, 'android', 'app')).existsSync();
  }

  bool get isFlutterApp =>
      !nativeOnly &&
      (dependencies.containsKey('flutter') || hasAndroid || hasIos);

  /// Whether [package] is a direct dependency (not dev-only).
  bool dependsOn(String package) => dependencies.containsKey(package);

  /// Whether [package] is anywhere in the resolved graph (pubspec.lock), or
  /// a direct dependency when no lock file exists.
  bool usesPackage(String package) =>
      locked.containsKey(package) || dependencies.containsKey(package);

  /// Absolute path for a project-relative path.
  String abs(String relative) => p.join(root, relative);

  String rel(String absolute) => slash(p.relative(absolute, from: root));

  /// Loads the project at [path]. Throws [FileSystemException] when there is
  /// no `pubspec.yaml`.
  static Project load(String path, {AegisConfig? config}) {
    final root = p.normalize(p.absolute(path));
    final pubspecFile = File(p.join(root, 'pubspec.yaml'));
    final project = Project._(root, config ?? AegisConfig.load(root));
    if (!pubspecFile.existsSync()) {
      project._loadNative();
      project._loadBuildScripts();
      project._loadGitignore();
      return project;
    }
    project._loadPubspec(pubspecFile.readAsStringSync());
    project._loadLock();
    project._loadDart();
    project._loadFirstPartyPackages();
    project._loadAndroid();
    project._loadIos();
    project._loadCrossPlatform(
        discoverNativeFiles(root, excluded: project.config.isExcluded));
    project._loadBuildScripts();
    project._loadGitignore();
    return project;
  }

  void _loadNative() {
    final inventory = discoverNativeFiles(root, excluded: config.isExcluded);
    if (!inventory.recognized) {
      throw FileSystemException(
          'No supported source project found (Flutter, native, JavaScript/TypeScript or Kotlin Multiplatform)',
          root);
    }
    nativeOnly = true;
    name = p.basename(root);
    nativeSourceIssues.addAll(inventory.issues);
    _loadCrossPlatform(inventory);
    for (final path in inventory.files) {
      if (!{'.kt', '.java', '.swift', '.m', '.mm', '.h'}
          .contains(p.extension(path))) {
        continue;
      }
      final file = _readNative(path);
      if (file == null) continue;
      if ({'.kt', '.java'}.contains(p.extension(path))) {
        final sourceSet =
            RegExp(r'(?:^|/)src/([^/]+)/').firstMatch(path)?.group(1);
        if (sourceSet != null &&
            sourceSet.endsWith('Main') &&
            sourceSet != 'androidMain') {
          sharedNativeSources.add(file);
        } else {
          androidNativeSources.add(file);
        }
      } else {
        iosNativeSources.add(file);
      }
    }
    _nativeAndroid = androidNativeSources.isNotEmpty;
    _nativeIos = iosNativeSources.any((f) => !f.path.endsWith('.h')) ||
        inventory.projects.isNotEmpty;
    final manifests = inventory.files
        .where((f) =>
            p.basename(f) == 'AndroidManifest.xml' &&
            (!f.contains('/src/') ||
                {'main', 'androidMain'}.contains(p.basename(p.dirname(f)))))
        .toList();
    // Flavor/build-type manifests require Gradle merging, not independent
    // application defaults. Keep their absence from this source pass explicit.
    nativeSourceIssues.addAll(inventory.files.where((f) =>
        p.basename(f) == 'AndroidManifest.xml' &&
        !manifests.contains(f) &&
        p.basename(p.dirname(f)) != 'debug'));
    for (final manifest in manifests) {
      final context = Project._(root, config)
        ..nativeOnly = true
        ..name = name
        .._nativeAndroid = true;
      context.androidManifest = _readNative(manifest);
      try {
        context.androidManifestXml = context.androidManifest == null
            ? null
            : XmlDocument.parse(context.androidManifest!.text);
      } catch (_) {/* The configuration rules report unreadable XML. */}
      final sourceSet = p.dirname(manifest);
      context.androidResourceDir = p.posix.join(sourceSet, 'res');
      // Standard Gradle module/src/<source-set>/AndroidManifest.xml layout.
      final module = p.basename(p.dirname(sourceSet)) == 'src'
          ? p.dirname(p.dirname(sourceSet))
          : sourceSet;
      context.androidSourceRoot = module;
      context.appGradle = _optionalNative(p.join(module, 'build.gradle.kts')) ??
          _optionalNative(p.join(module, 'build.gradle'));
      final app = context.androidManifestXml
          ?.findAllElements('application')
          .firstOrNull;
      final ref =
          app == null ? null : androidAttr(app, 'networkSecurityConfig');
      context.networkSecurityConfigReference = ref;
      if (ref != null && RegExp(r'^@xml/[A-Za-z0-9_]+$').hasMatch(ref)) {
        context.networkSecurityConfig = _optionalNative(p.join(
            context.androidResourceDir, 'xml', '${ref.substring(5)}.xml'));
        try {
          context.networkSecurityConfigXml =
              context.networkSecurityConfig == null
                  ? null
                  : XmlDocument.parse(context.networkSecurityConfig!.text);
        } catch (_) {/* Reported by network rules. */}
      }
      context.androidNativeSources.addAll(androidNativeSources
          .where((f) => p.isWithin(module, f.path) || module == '.'));
      nativeContexts.add(context);
      _nativeAndroid = true;
    }
    final plists =
        inventory.files.where((f) => p.basename(f) == 'Info.plist').toList();
    if (_nativeIos || plists.isNotEmpty) {
      final iosEntitlements = <String, Map<String, Object?>>{};
      for (final path
          in inventory.files.where((f) => f.endsWith('.entitlements'))) {
        final f = _readNative(path);
        final data = f == null ? null : parsePlist(f.text);
        if (data != null) {
          iosEntitlements[path] = data;
        } else {
          nativeSourceIssues.add(path);
        }
      }
      for (final path in plists.isEmpty ? <String?>[null] : plists) {
        final context = Project._(root, config)
          ..nativeOnly = true
          ..name = name
          .._nativeIos = true;
        context.infoPlist = path == null ? null : _readNative(path);
        context.infoPlistData = context.infoPlist == null
            ? null
            : parsePlist(context.infoPlist!.text);
        context.entitlements.addAll(iosEntitlements);
        context.iosNativeSources.addAll(iosNativeSources);
        nativeContexts.add(context);
      }
      entitlements.addAll(iosEntitlements);
      _nativeIos = true;
    }
    if (_nativeAndroid && manifests.isEmpty) {
      nativeContexts.add(Project._(root, config)
        ..nativeOnly = true
        ..name = name
        .._nativeAndroid = true);
    }
    for (final context in nativeContexts) {
      context.sharedNativeSources.addAll(sharedNativeSources);
      context.scriptSources.addAll(scriptSources);
      if (androidManifest == null && context.androidManifest != null) {
        androidManifest = context.androidManifest;
        androidManifestXml = context.androidManifestXml;
        appGradle = context.appGradle;
        androidResourceDir = context.androidResourceDir;
        androidSourceRoot = context.androidSourceRoot;
      }
      infoPlist ??= context.infoPlist;
      infoPlistData ??= context.infoPlistData;
    }
  }

  void _loadCrossPlatform(NativeFiles inventory) {
    if (!nativeOnly) nativeSourceIssues.addAll(inventory.issues);
    final loadedNativePaths = nativeSources.map((f) => f.path).toSet();
    for (final path in inventory.files) {
      final ext = p.extension(path);
      if (!nativeOnly &&
          {'.kt', '.java', '.swift', '.m', '.mm', '.h'}.contains(ext) &&
          !loadedNativePaths.contains(path)) {
        final file = _readNative(path);
        if (file != null) {
          loadedNativePaths.add(path);
          if ({'.kt', '.java'}.contains(ext)) {
            final sourceSet =
                RegExp(r'(?:^|/)src/([^/]+)/').firstMatch(path)?.group(1);
            if (sourceSet != null &&
                sourceSet.endsWith('Main') &&
                sourceSet != 'androidMain') {
              sharedNativeSources.add(file);
            } else {
              androidNativeSources.add(file);
            }
          } else {
            iosNativeSources.add(file);
          }
        }
      }
      if (scriptExtensions.contains(ext)) {
        final file = _readNative(path);
        if (file != null) scriptSources.add(file);
      } else if (unsupportedSourceExtensions.contains(ext)) {
        (_isDesktopRunner(path) ? desktopSources : unsupportedSources)
            .add(path);
      } else if ({'build.gradle', 'build.gradle.kts'}
          .contains(p.basename(path))) {
        final file = _readNative(path);
        if (file != null &&
            RegExp(r'org\.jetbrains\.kotlin\.multiplatform|kotlin\s*\(\s*["\x27]multiplatform')
                .hasMatch(file.text)) {
          sourceFrameworks.add('Kotlin Multiplatform');
        }
      } else if (p.basename(path) == 'package.json') {
        final file = _readNative(path);
        if (file == null) continue;
        try {
          final json = jsonDecode(file.text);
          if (json is! Map) throw const FormatException('Expected object');
          final deps = json['dependencies'];
          if (deps != null && deps is! Map) {
            throw const FormatException('Expected dependencies object');
          }
          for (final entry in const {
            'react-native': 'React Native',
            'expo': 'Expo',
            '@capacitor/core': 'Capacitor',
            '@ionic/react': 'Ionic',
            '@ionic/angular': 'Ionic',
            '@ionic/vue': 'Ionic',
            '@nativescript/core': 'NativeScript',
            'cordova': 'Cordova',
          }.entries) {
            if (deps is Map && deps.containsKey(entry.key)) {
              sourceFrameworks.add(entry.value);
            }
          }
        } catch (_) {
          nativeSourceIssues.add(path);
        }
      }
      if (ext == '.kt' &&
          RegExp(r'(?:^|/)src/(?:common|ios|native|apple|js|wasmJs)[^/]*Main/')
              .hasMatch(path)) {
        sourceFrameworks.add('Kotlin Multiplatform');
      }
    }
    if (scriptSources.isNotEmpty && sourceFrameworks.isEmpty) {
      sourceFrameworks.add('JavaScript/TypeScript');
    }
  }

  /// Whether [path] is under a `windows/` or `linux/` folder that sits next
  /// to a pubspec.yaml.
  bool _isDesktopRunner(String path) {
    final parts = path.split('/');
    for (var i = 0; i < parts.length - 1; i++) {
      if (!const {'windows', 'linux'}.contains(parts[i])) continue;
      final pubspec = p.joinAll([root, ...parts.sublist(0, i), 'pubspec.yaml']);
      if (File(pubspec).existsSync()) return true;
    }
    return false;
  }

  ProjectFile? _readNative(String path) {
    // Relative paths always use `/`: excludes, findings and baselines must
    // match on Windows too, where p.join gives `\`.
    final relative = path.replaceAll('\\', '/');
    if (_nativeReadCache.containsKey(relative)) {
      return _nativeReadCache[relative];
    }
    try {
      final file = File(abs(relative));
      if (config.isExcluded(relative) ||
          FileSystemEntity.typeSync(file.path, followLinks: false) !=
              FileSystemEntityType.file) {
        throw const FormatException('Excluded or non-regular source');
      }
      final size = file.lengthSync();
      if (size > 4 * 1024 * 1024 || _nativeBytes + size > 64 * 1024 * 1024) {
        throw const FormatException('Source size limit');
      }
      _nativeBytes += size;
      return _nativeReadCache[relative] =
          ProjectFile(relative, file.readAsStringSync());
    } catch (_) {
      nativeSourceIssues.add(relative);
      _nativeReadCache[relative] = null;
      return null;
    }
  }

  ProjectFile? _optionalNative(String relative) =>
      FileSystemEntity.typeSync(abs(relative), followLinks: false) ==
              FileSystemEntityType.notFound
          ? null
          : _readNative(relative);

  /// A project with no source code, used to audit an APK on its own.
  static Project binaryOnly(String path, ApkContext apk,
      {AegisConfig? config}) {
    final root = p.normalize(p.absolute(path));
    final project = Project._(root, config ?? AegisConfig.load(root))
      ..hasSource = false
      ..apk = apk;
    project.name = apk.packageName ?? p.basenameWithoutExtension(apk.path);
    return project;
  }

  static Project ipaOnly(String path, IpaContext ipa, {AegisConfig? config}) {
    final root = p.normalize(p.absolute(path));
    final project = Project._(root, config ?? AegisConfig.load(root))
      ..hasSource = false
      ..name = ipa.bundleId;
    return project;
  }

  void useIpa(IpaContext artifact, IosSignature signature) {
    ipa = artifact;
    iosSignature = signature;
    final infoPath = '${artifact.label}!/${artifact.appPath}/Info.plist';
    infoPlist = ProjectFile(infoPath, '');
    infoPlistData = artifact.info;
    entitlements.clear();
    for (final slice in artifact.machO) {
      if (slice.entitlements case final value?) {
        entitlements[
                '${artifact.label}!/${artifact.appPath}/${artifact.executable} [${slice.architecture}]'] =
            value;
      }
    }
  }

  void _loadPubspec(String text) {
    final Object? doc;
    try {
      doc = loadYaml(text);
    } on YamlException catch (e) {
      throw FormatException('Invalid pubspec.yaml: ${e.message}');
    }
    if (doc is! Map) throw const FormatException('pubspec.yaml must be a map.');
    pubspec = doc;
    name = (pubspec['name'] ?? p.basename(root)).toString();
    void fill(Object? section, Map<String, Object?> into) {
      if (section is Map) {
        section.forEach((k, v) => into[k.toString()] = v);
      }
    }

    fill(pubspec['dependencies'], dependencies);
    fill(pubspec['dev_dependencies'], devDependencies);
    fill(pubspec['dependency_overrides'], dependencyOverrides);

    final flutter = pubspec['flutter'];
    if (flutter is Map && flutter['assets'] is List) {
      for (final a in flutter['assets'] as List) {
        if (a is String) {
          assets.add(a);
        } else if (a is Map && a['path'] != null) {
          assets.add(a['path'].toString());
        }
      }
    }
  }

  /// [relative] in the project root or, for members of a pub workspace
  /// (`resolution: workspace`), in up to three parent folders.
  File? _findUp(String relative) {
    final levels = pubspec['resolution'] == 'workspace' ? 4 : 1;
    var dir = root;
    for (var i = 0; i < levels; i++) {
      final f = File(p.join(dir, relative));
      if (f.existsSync()) return f;
      final parent = p.dirname(dir);
      if (parent == dir) break;
      dir = parent;
    }
    return null;
  }

  void _loadLock() {
    final f = _findUp('pubspec.lock');
    if (f == null) return;
    try {
      final doc = loadYaml(f.readAsStringSync());
      final pkgs = doc is Map ? doc['packages'] : null;
      if (pkgs is! Map) {
        lockIssue = En.lockPackagesMissing;
        lockIssueAr = Ar.lockPackagesMissing;
        return;
      }
      pkgs.forEach((k, v) {
        if (v is Map) {
          final description = v['description'];
          locked[k.toString()] = LockedPackage(
              k.toString(),
              (v['version'] ?? '').toString(),
              (v['source'] ?? 'hosted').toString(),
              url: description is Map ? description['url']?.toString() : null);
        }
      });
    } catch (_) {
      lockIssue = En.lockUnreadable;
      lockIssueAr = Ar.lockUnreadable;
    }
  }

  static final _generated = RegExp(
      r'(\.g|\.freezed|\.gr|\.config|\.mocks|\.pb|\.pbenum|\.pbjson|\.chopper|\.gen)\.dart$');

  void _loadDart() {
    for (final dir in const ['lib', 'bin']) {
      final d = Directory(p.join(root, dir));
      if (!d.existsSync()) continue;
      for (final e in d.listSync(recursive: true, followLinks: false)) {
        if (e is! File || !e.path.endsWith('.dart')) continue;
        final r = rel(e.path);
        if (config.isExcluded(r)) continue;
        if (_generated.hasMatch(r)) {
          _generatedPaths.add(r);
          continue;
        }
        if (r.startsWith('lib/generated/') || r.contains('/l10n/generated')) {
          continue;
        }
        if (_tryDart(r, e) case final f?) dartFiles.add(f);
      }
    }
    dartFiles.sort((a, b) => a.path.compareTo(b.path));
  }

  /// Adds the Dart code of git and path dependencies: in most companies these
  /// are your own packages (auth, networking, storage) and that is where the
  /// security-relevant code lives. pub.dev packages are not scanned.
  void _loadFirstPartyPackages() {
    if (!config.scanPackages) return;
    final cfgFile = _findUp(p.join('.dart_tool', 'package_config.json'));
    if (cfgFile == null) return;
    Object? json;
    try {
      json = jsonDecode(cfgFile.readAsStringSync());
    } catch (_) {
      return;
    }
    final packages = json is Map ? json['packages'] : null;
    if (packages is! List) return;
    final base = Uri.directory(cfgFile.parent.path);
    for (final e in packages) {
      if (e is! Map) continue;
      final pkg = e['name']?.toString();
      final rootUri = e['rootUri']?.toString();
      if (pkg == null || rootUri == null || pkg == name) continue;
      final source = locked[pkg]?.source;
      if (source != 'git' && source != 'path') continue;
      final pkgRoot =
          base.resolve(rootUri.endsWith('/') ? rootUri : '$rootUri/');
      final libDir = Directory.fromUri(
          pkgRoot.resolve(e['packageUri']?.toString() ?? 'lib/'));
      if (!libDir.existsSync()) continue;
      // A path dependency inside lib/ would be scanned twice.
      if (p.isWithin(p.join(root, 'lib'), libDir.path)) continue;
      var count = 0;
      for (final f in libDir.listSync(recursive: true, followLinks: false)) {
        if (f is! File || !f.path.endsWith('.dart')) continue;
        final inLib = slash(p.relative(f.path, from: libDir.path));
        if (_generated.hasMatch(inLib) || inLib.startsWith('generated/')) {
          continue;
        }
        final virtual = 'package:$pkg/$inLib';
        if (config.isExcluded(virtual)) continue;
        if (_tryDart(virtual, f) case final file?) {
          dartFiles.add(file);
          count++;
        }
      }
      if (count > 0) scannedPackages.add(pkg);
    }
    scannedPackages.sort();
  }

  ProjectFile? _read(String relative) {
    final f = File(p.join(root, relative));
    if (!f.existsSync()) return null;
    try {
      return ProjectFile(slash(relative), f.readAsStringSync());
    } catch (_) {
      return null;
    }
  }

  void _loadAndroid() {
    if (!hasAndroid) return;
    androidManifest = _read('android/app/src/main/AndroidManifest.xml');
    if (androidManifest != null) {
      try {
        androidManifestXml = XmlDocument.parse(androidManifest!.text);
      } catch (_) {
        // Invalid XML: the rules report the file as not applicable.
      }
    }
    appGradle = _read('android/app/build.gradle.kts') ??
        _read('android/app/build.gradle');

    final app = androidManifestXml == null
        ? null
        : firstElement(androidManifestXml!, 'application');
    final nsc = app == null ? null : androidAttr(app, 'networkSecurityConfig');
    networkSecurityConfigReference = nsc;
    if (nsc != null && nsc.startsWith('@xml/')) {
      networkSecurityConfig =
          _read('android/app/src/main/res/xml/${nsc.substring(5)}.xml');
      if (networkSecurityConfig != null) {
        try {
          networkSecurityConfigXml =
              XmlDocument.parse(networkSecurityConfig!.text);
        } catch (_) {
          // Invalid XML: the rules report the file as not applicable.
        }
      }
    }

    for (final dir in const [
      'android/app/src/main/kotlin',
      'android/app/src/main/java'
    ]) {
      final d = Directory(p.join(root, dir));
      if (!d.existsSync()) continue;
      for (final e in d.listSync(recursive: true, followLinks: false)) {
        if (e is File && (e.path.endsWith('.kt') || e.path.endsWith('.java'))) {
          final f = _read(rel(e.path));
          if (f != null) androidNativeSources.add(f);
        }
      }
    }
  }

  void _loadIos() {
    if (!hasIos) return;
    infoPlist = _read('ios/Runner/Info.plist');
    if (infoPlist != null) infoPlistData = parsePlist(infoPlist!.text);

    final runner = Directory(p.join(root, 'ios', 'Runner'));
    if (runner.existsSync()) {
      for (final e in runner.listSync(recursive: true, followLinks: false)) {
        if (e is! File) continue;
        if (e.path.endsWith('.entitlements')) {
          final f = _read(rel(e.path));
          final data = f == null ? null : parsePlist(f.text);
          if (data != null) entitlements[f!.path] = data;
        } else if (e.path.endsWith('.swift') || e.path.endsWith('.m')) {
          final f = _read(rel(e.path));
          if (f != null) iosNativeSources.add(f);
        }
      }
    }
  }

  void _loadBuildScripts() {
    const fixed = [
      'codemagic.yaml',
      'bitrise.yml',
      'azure-pipelines.yml',
      '.gitlab-ci.yml',
      'bitbucket-pipelines.yml',
      'Jenkinsfile',
      'Makefile',
      'melos.yaml',
      'fastlane/Fastfile',
      'android/fastlane/Fastfile',
      'ios/fastlane/Fastfile',
      'appcenter-post-clone.sh',
    ];
    for (final f in fixed) {
      final file = _read(f);
      if (file != null) buildScripts.add(file);
    }
    for (final dir in const [
      '.github/workflows',
      'scripts',
      '.circleci',
      'ci'
    ]) {
      final d = Directory(p.join(root, dir));
      if (!d.existsSync()) continue;
      for (final e in d.listSync(recursive: true, followLinks: false)) {
        if (e is File &&
            (e.path.endsWith('.yml') ||
                e.path.endsWith('.yaml') ||
                e.path.endsWith('.sh'))) {
          final file = _read(rel(e.path));
          if (file != null) buildScripts.add(file);
        }
      }
    }
    final rootDir = Directory(root);
    for (final e in rootDir.listSync(followLinks: false)) {
      if (e is File && e.path.endsWith('.sh')) {
        final file = _read(rel(e.path));
        if (file != null) buildScripts.add(file);
      }
    }
  }

  void _loadGitignore() {
    for (final f in const [
      '.gitignore',
      'android/.gitignore',
      'ios/.gitignore'
    ]) {
      final file = _read(f);
      if (file == null) continue;
      final prefix = f.contains('/') ? '${p.dirname(f)}/' : '';
      for (final line in file.text.split('\n')) {
        final l = line.trim();
        if (l.isEmpty || l.startsWith('#')) continue;
        gitignore
            .add(l.startsWith('/') ? '$prefix${l.substring(1)}' : '$prefix$l');
        if (!l.contains('/')) gitignore.add(l); // matches at any depth
      }
    }
  }

  /// Rough `.gitignore` check for [relativePath].
  bool isGitIgnored(String relativePath) {
    final base = p.basename(relativePath);
    for (final pattern in gitignore) {
      final cleaned = pattern.endsWith('/')
          ? pattern.substring(0, pattern.length - 1)
          : pattern;
      if (cleaned == relativePath || cleaned == base) return true;
      if (cleaned.contains('*')) {
        final re = globToRegExp(cleaned);
        if (re.hasMatch(relativePath) || re.hasMatch(base)) return true;
      }
      if (relativePath.startsWith('$cleaned/')) return true;
    }
    return false;
  }

  /// Folders never read below the folder a search starts in: build output,
  /// tool caches and installed dependencies. They can hold hundreds of
  /// thousands of files (`node_modules`), so they are not even listed.
  static const skippedFolders = {
    'build', '.dart_tool', '.git', 'node_modules', 'Pods', '.gradle', //
    'DerivedData', '.idea', '.symlinks', '.cxx', '.externalNativeBuild',
  };

  /// Files on disk below [dir] (relative) matching [test].
  List<String> findFiles(String dir, bool Function(String rel) test) {
    final d = Directory(p.join(root, dir));
    if (!d.existsSync()) return const [];
    final out = <String>[];
    final pending = [d];
    while (pending.isNotEmpty) {
      final List<FileSystemEntity> entries;
      try {
        entries = pending.removeLast().listSync(followLinks: false);
      } on FileSystemException {
        continue;
      }
      for (final e in entries) {
        if (e is Directory) {
          if (!skippedFolders.contains(p.basename(e.path))) pending.add(e);
        } else if (e is File) {
          final r = rel(e.path);
          if (test(r)) out.add(r);
        }
      }
    }
    return out;
  }
}

/// First element named [name] anywhere in [doc].
XmlElement? firstElement(XmlNode doc, String name) {
  for (final e in doc.findAllElements(name)) {
    return e;
  }
  return null;
}

/// Reads `android:<name>` from [e].
String? androidAttr(XmlElement e, String name) {
  for (final a in e.attributes) {
    if (a.name.local == name &&
        (a.name.prefix == 'android' || a.name.namespaceUri == androidNs)) {
      return a.value;
    }
  }
  return null;
}
