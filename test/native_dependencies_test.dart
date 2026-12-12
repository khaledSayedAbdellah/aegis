import 'package:aegis/src/model.dart';
import 'package:aegis/src/project/native_dependencies.dart';
import 'package:aegis/src/rules/dependency_rules.dart';
import 'package:test/test.dart';

List<String> parse(String file, String text) => [
      for (final d in parseNativeDependencies([(file, text)]))
        '${d.ecosystem} ${d.name} ${d.version}'
    ];

void main() {
  test('Gradle files: exact coordinates only', () {
    expect(parse('android/app/build.gradle', '''
dependencies {
    implementation 'com.squareup.okhttp3:okhttp:3.12.0'
    implementation("com.google.code.gson:gson:2.8.5")
    implementation platform("com.google.firebase:firebase-bom:32.7.0")
    implementation "androidx.core:core-ktx:\$coreVersion"
    implementation 'com.example:lib:1.+'
    debugImplementation 'com.github.chuckerteam.chucker:library:4.0.0'
}
'''), [
      'Maven com.squareup.okhttp3:okhttp 3.12.0',
      'Maven com.google.code.gson:gson 2.8.5',
      'Maven com.google.firebase:firebase-bom 32.7.0',
    ]);
  });

  test('version catalogs and Gradle lock files', () {
    expect(parse('gradle/libs.versions.toml', '''
[versions]
okhttp = "4.9.0"  # pinned
[libraries]
okhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }
retrofit = { group = "com.squareup.retrofit2", name = "retrofit", version = "2.9.0" }
gson = "com.google.code.gson:gson:2.10.1"
'''), [
      'Maven com.squareup.okhttp3:okhttp 4.9.0',
      'Maven com.squareup.retrofit2:retrofit 2.9.0',
      'Maven com.google.code.gson:gson 2.10.1',
    ]);
    expect(parse('app/gradle.lockfile', '''
# This is a Gradle generated file
com.squareup.okio:okio:2.8.0=releaseRuntimeClasspath
empty=
'''), ['Maven com.squareup.okio:okio 2.8.0']);
  });

  test('npm lock files', () {
    expect(parse('package-lock.json', '''
{"lockfileVersion": 3, "packages": {
  "": {"name": "app"},
  "node_modules/axios": {"version": "0.21.0"},
  "node_modules/@babel/core": {"version": "7.20.0"},
  "node_modules/a/node_modules/ms": {"version": "2.0.0"}
}}'''), [
      'npm axios 0.21.0',
      'npm @babel/core 7.20.0',
      'npm ms 2.0.0',
    ]);
    expect(parse('yarn.lock', '''
# yarn lockfile v1

"@babel/core@^7.0.0", "@babel/core@^7.20.0":
  version "7.20.0"
  resolved "https://registry.yarnpkg.com/..."

axios@^0.21.0:
  version "0.21.0"
'''), ['npm @babel/core 7.20.0', 'npm axios 0.21.0']);
  });

  test('npm: every installed version of a package', () {
    expect(parse('package-lock.json', '''
{"lockfileVersion": 3, "packages": {
  "node_modules/b/node_modules/lodash": {"version": "4.17.11"},
  "node_modules/c/node_modules/lodash": {"version": "4.17.11"},
  "node_modules/lodash": {"version": "4.17.21"}
}}'''), ['npm lodash 4.17.11', 'npm lodash 4.17.21']);
    expect(parse('package-lock.json', '''
{"lockfileVersion": 1, "dependencies": {
  "b": {"version": "1.0.0",
        "dependencies": {"lodash": {"version": "4.17.11"}}},
  "lodash": {"version": "4.17.21"}
}}'''), ['npm b 1.0.0', 'npm lodash 4.17.11', 'npm lodash 4.17.21']);
    expect(parse('yarn.lock', '''
lodash@4.17.11:
  version "4.17.11"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.11.tgz#abc"

lodash@^4.17.20:
  version "4.17.21"
  dependencies:
    version "9.9.9"
'''), ['npm lodash 4.17.11', 'npm lodash 4.17.21']);
  });

  test('npm: an alias is looked up by its real name', () {
    expect(parse('package-lock.json', '''
{"packages": {
  "node_modules/old-lodash": {"name": "lodash", "version": "4.17.11"}
}}'''), ['npm lodash 4.17.11']);
    expect(parse('package-lock.json', '''
{"dependencies": {"old-lodash": {"version": "npm:lodash@4.17.11"}}}'''),
        ['npm lodash 4.17.11']);
    expect(parse('yarn.lock', '''
"old@npm:@types/lodash@4.14.0":
  version "4.14.0"
'''), ['npm @types/lodash 4.14.0']);
  });

  test('npm: development packages are build-only', () {
    final deps = parseNativeDependencies([
      (
        'package-lock.json',
        '''
{"packages": {
  "node_modules/jest": {"version": "29.0.0", "dev": true},
  "node_modules/fsevents": {"version": "2.0.0", "devOptional": true},
  "node_modules/axios": {"version": "0.21.0"},
  "node_modules/jest/node_modules/axios": {"version": "0.21.0", "dev": true}
}}'''
      )
    ]);
    expect([for (final d in deps) '${d.name} ${d.buildOnly}'],
        ['jest true', 'fsevents false', 'axios false']);
  });

  test('Gradle: commented-out dependencies are not read', () {
    final deps = parseNativeDependencies([
      (
        'package:foo/android/build.gradle',
        'dependencies {\n'
            '  implementation "com.squareup.okhttp3:okhttp:4.9.0"\n'
            '}\n'
      ),
      (
        'android/app/build.gradle',
        '''
// def gsonVersion = "2.0.0"
/* implementation "com.example:block:1.0.0"
   implementation "com.example:block2:1.0.0" */
def repo = "https://example.com/maven"
dependencies {
  // implementation "com.squareup.okhttp3:okhttp:4.12.0"
  implementation "com.example:lib:1.0.0" // aegis:ignore AEG-C01
}
'''
      ),
    ]);
    // The plugin's okhttp ships: the higher version is only in a comment.
    expect([
      for (final d in deps) '${d.name} ${d.version}'
    ], [
      'com.squareup.okhttp3:okhttp 4.9.0',
      'com.example:lib 1.0.0',
    ]);
    expect(deps.last.line, 7);
    expect(deps.last.snippet,
        'implementation "com.example:lib:1.0.0" // aegis:ignore AEG-C01');
  });

  test('Package.resolved, versions 1 and 2', () {
    expect(
        parse(
            'ios/Runner.xcworkspace/xcshareddata/swiftpm/Package.resolved', '''
{"pins": [
  {"identity": "swift-nio", "location": "https://github.com/apple/swift-nio.git",
   "state": {"revision": "abc", "version": "2.0.0"}},
  {"identity": "branchy", "location": "https://github.com/x/branchy",
   "state": {"branch": "main", "revision": "def"}}
], "version": 2}'''),
        ['SwiftURL github.com/apple/swift-nio 2.0.0']);
    expect(parse('Package.resolved', '''
{"object": {"pins": [
  {"package": "Alamofire", "repositoryURL": "git@github.com:Alamofire/Alamofire.git",
   "state": {"version": "4.8.0"}}
]}, "version": 1}'''), ['SwiftURL github.com/Alamofire/Alamofire 4.8.0']);
  });

  test('Gradle versions from variables and gradle.properties', () {
    final deps = parseNativeDependencies([
      (
        'android/gradle.properties',
        'okioVersion=2.8.0\norg.gradle.jvmargs=-Xmx4G\n'
      ),
      (
        'android/build.gradle',
        '''
ext {
    okhttp_version = '3.12.0'
}
'''
      ),
      (
        'android/app/build.gradle.kts',
        '''
val gsonVersion = "2.8.5"
dependencies {
    implementation("com.squareup.okhttp3:okhttp:\${rootProject.ext.okhttp_version}")
    implementation("com.google.code.gson:gson:\$gsonVersion")
    implementation("com.squareup.okio:okio:\$okioVersion")
    implementation("com.example:unknown:\$missing")
}
'''
      ),
    ]);
    expect([
      for (final d in deps) '${d.name} ${d.version}'
    ], [
      'com.squareup.okhttp3:okhttp 3.12.0',
      'com.google.code.gson:gson 2.8.5',
      'com.squareup.okio:okio 2.8.0',
    ]);
  });

  test('Gradle: build-only configurations, line and declaration', () {
    final deps = parseNativeDependencies([
      (
        'package:sensors_plus/android/build.gradle.kts',
        '''
buildscript {
    dependencies {
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.3.0")
    }
}
dependencies {
    implementation("com.google.guava:guava:33.5.0-android")
    kapt("com.google.dagger:dagger-compiler:2.50")
    ksp("androidx.room:room-compiler:2.6.1")
    compileOnly("javax.annotation:jsr250-api:1.0")
}
'''
      ),
    ]);
    expect([
      for (final d in deps) '${d.name} ${d.buildOnly}'
    ], [
      'org.jetbrains.kotlin:kotlin-gradle-plugin true',
      'com.google.guava:guava false',
      'com.google.dagger:dagger-compiler true',
      'androidx.room:room-compiler true',
      'javax.annotation:jsr250-api true',
    ]);
    expect(deps.first.line, 3);
    expect(deps.first.snippet,
        'classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.3.0")');
    expect(deps[1].line, 7);
  });

  test('Gradle: a version also shipped is not build-only', () {
    final deps = parseNativeDependencies([
      ('a/build.gradle', "classpath 'com.example:lib:1.0.0'\n"),
      ('b/build.gradle', "implementation 'com.example:lib:1.0.0'\n"),
    ]);
    expect(deps.single.buildOnly, isFalse);
    expect(deps.single.file, 'b/build.gradle');
  });

  test('Gradle: the app asking for a higher version hides the plugin one', () {
    List<String> run(String app) => [
          for (final d in parseNativeDependencies([
            (
              'package:camera_android_camerax/android/build.gradle',
              '''
buildscript { dependencies { classpath "com.example:tool:1.0.0" } }
dependencies {
    implementation("com.google.guava:guava:33.5.0-android")
    implementation("com.example:other:2.0.0")
}
'''
            ),
            ('android/app/build.gradle', app),
          ]))
            '${d.file.split('/').first} ${d.name} ${d.version}'
        ];
    // Higher in the app: the plugin's version never ships.
    expect(
        run('dependencies {\n'
            '  implementation("com.google.guava:guava:33.7.2-android")\n'
            '  classpath "com.example:tool:2.0.0"\n'
            '}\n'),
        [
          'package:camera_android_camerax com.example:tool 1.0.0',
          'package:camera_android_camerax com.example:other 2.0.0',
          'android com.google.guava:guava 33.7.2-android',
          'android com.example:tool 2.0.0',
        ]);
    // Lower or equal in the app: Gradle still picks the plugin's version.
    expect(
        run('implementation("com.google.guava:guava:33.0.0-android")\n'),
        contains('package:camera_android_camerax com.google.guava:guava '
            '33.5.0-android'));
  });

  test('compareVersions', () {
    expect(compareVersions('33.5.0-android', '33.7.2-android'), lessThan(0));
    expect(compareVersions('1.10', '1.9'), greaterThan(0));
    expect(compareVersions('1.10', '1.10.0'), 0);
    expect(compareVersions('2.0.0', '2.0.0'), 0);
  });

  test('AEG-C01 severity from the advisory', () {
    Map<String, Object?> record(String? rating) => {
          'id': 'GHSA-x',
          if (rating != null) 'database_specific': {'severity': rating}
        };
    expect(advisorySeverity(record('MODERATE')), Severity.medium);
    expect(advisorySeverity(record('critical')), Severity.critical);
    expect(advisorySeverity(record('LOW')), Severity.low);
    expect(advisorySeverity(record(null)), isNull);
    expect(advisorySeverity('nope'), isNull);

    Severity sev(List<Severity?> a, {bool buildOnly = false}) =>
        dependencySeverity(buildOnly: buildOnly, advisories: a);
    expect(sev([Severity.medium]), Severity.medium);
    expect(sev([Severity.low, Severity.medium]), Severity.medium);
    // Never above the rule's high; an unrated advisory counts as high.
    expect(sev([Severity.critical]), Severity.high);
    expect(sev([null, Severity.low]), Severity.high);
    // Build tools are low whatever their advisory says.
    expect(sev([Severity.critical], buildOnly: true), Severity.low);
  });
}
