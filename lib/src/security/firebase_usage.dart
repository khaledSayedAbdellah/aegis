/// Which Firebase services a project uses, on every platform aegis reads:
/// Dart packages (Flutter), Gradle files and version catalogs (native Android
/// and Kotlin Multiplatform), CocoaPods, Swift Package Manager and Xcode
/// projects (native iOS), npm packages (React Native, Capacitor, Ionic) and
/// imports of the Firebase web SDK in JS/TS sources.
library;

import 'package:path/path.dart' as p;

import '../project.dart';
import '../project/native_dependencies.dart';
import '../util.dart';

/// The Firebase services whose backend App Check can enforce, by the key the
/// patterns below capture, with the name shown in findings. Cloud Messaging,
/// Analytics, Crashlytics, Remote Config and the like have no App Check
/// enforcement, so an app that only uses those gains nothing from it.
const appCheckProtectedServices = {
  'firestore': 'Cloud Firestore',
  'database': 'Realtime Database',
  'storage': 'Cloud Storage',
  'functions': 'Cloud Functions',
  'auth': 'Firebase Authentication',
  'ai': 'Firebase AI Logic',
  'dataconnect': 'Data Connect',
};

const _dartPackages = {
  'cloud_firestore': 'firestore',
  'firebase_database': 'database',
  'firebase_storage': 'storage',
  'cloud_functions': 'functions',
  'firebase_auth': 'auth',
  'firebase_ai': 'ai',
  'firebase_vertexai': 'ai',
  'firebase_data_connect': 'dataconnect',
  'firebase_app_check': 'appcheck',
};

/// `firebase-firestore`, `firebase-firestore-ktx`, `dev.gitlive:firebase-auth`,
/// `firebase-appcheck-playintegrity`...
final _gradle =
    RegExp(r'firebase-(firestore|database|storage|functions|auth|ai|vertexai|'
        r'dataconnect|app-?check)(?![a-z])');

/// `pod 'FirebaseFirestore'`, `pod 'Firebase/Auth'`, `productName =
/// FirebaseStorage;`, `.product(name: "FirebaseAppCheck", ...)`. The word
/// boundary keeps out the internal `FirebaseAuthInterop` and
/// `FirebaseAppCheckInterop` pods that Firestore and Storage pull in.
final _apple = RegExp(r'\bFirebase/?(Firestore|Database|Storage|Functions|'
    r'Auth|AI|VertexAI|DataConnect|AppCheck)\b');

/// React Native Firebase and Capacitor Firebase packages in package.json.
final _npm = RegExp(r'"@(?:react-native-firebase|capacitor-firebase)/'
    r'(firestore|database|storage|functions|auth|authentication|ai|vertexai|'
    r'app-check)"');

/// Modular, compat and AngularFire imports of the Firebase web SDK.
final _import = RegExp(r'''['"](?:firebase|@angular/fire)/(?:compat/)?'''
    r'''(firestore|database|storage|functions|auth|ai|vertexai|'''
    r'''data-connect|app-check)(?:/lite)?['"]''');

/// Any Firebase at all, for the not-applicable note.
final _anyFirebase = RegExp(r'com\.google\.firebase|dev\.gitlive:firebase|'
    r'\bFirebase|"firebase"|@react-native-firebase/|@capacitor-firebase/|'
    r'@angular/fire');

const _files = {
  'build.gradle',
  'build.gradle.kts',
  'libs.versions.toml',
  'Podfile',
  'Podfile.lock',
  'project.pbxproj',
  'Package.swift',
  'package.json',
};

String _key(String raw) => switch (raw.toLowerCase()) {
      'authentication' => 'auth',
      'vertexai' => 'ai',
      'data-connect' => 'dataconnect',
      'appcheck' || 'app-check' => 'appcheck',
      final k => k,
    };

class FirebaseUsage {
  /// App Check-protected services in use (keys of
  /// [appCheckProtectedServices]), each with the file it was first found in.
  final Map<String, String> services = {};

  /// Where App Check was found, or null.
  String? appCheck;

  /// Whether the project uses Firebase at all.
  bool any = false;

  void _add(String key, String file) {
    if (key == 'appcheck') {
      appCheck ??= file;
    } else if (appCheckProtectedServices.containsKey(key)) {
      services.putIfAbsent(key, () => file);
    }
    any = true;
  }
}

/// Reads [project]'s dependency declarations and sources for Firebase.
FirebaseUsage firebaseUsage(Project project) {
  final out = FirebaseUsage();
  if (project.usesPackage('firebase_core')) out.any = true;
  for (final e in _dartPackages.entries) {
    if (project.usesPackage(e.key)) out._add(e.value, 'pubspec.yaml');
  }
  for (final (file, raw) in dependencyFiles(project.root, names: _files)) {
    if (project.config.isExcluded(file)) continue;
    final name = p.basename(file);
    final text = name.startsWith('build.gradle') ? stripCComments(raw) : raw;
    final pattern = switch (name) {
      'package.json' => _npm,
      'Podfile' ||
      'Podfile.lock' ||
      'project.pbxproj' ||
      'Package.swift' =>
        _apple,
      _ => _gradle,
    };
    for (final m in pattern.allMatches(text)) {
      out._add(_key(m[1]!), file);
    }
    if (_anyFirebase.hasMatch(text)) out.any = true;
  }
  for (final f in project.scriptSources) {
    for (final m in _import.allMatches(f.text)) {
      out._add(_key(m[1]!), f.path);
    }
  }
  return out;
}
