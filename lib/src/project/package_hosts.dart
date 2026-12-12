/// Which packages are public, so their names can be sent to a vulnerability
/// database. The name of a company's own package can give away its plans.
library;

import '../project.dart';

/// The hosts of the public registries, by OSV ecosystem, with the public
/// mirrors of pub.dev and npm.
const _publicHosts = {
  'Pub': {
    'pub.dev',
    'pub.dartlang.org',
    'pub.flutter-io.cn',
    'mirrors.tuna.tsinghua.edu.cn',
    'mirror.sjtu.edu.cn',
  },
  'npm': {
    'registry.npmjs.org',
    'registry.yarnpkg.com',
    'registry.npmmirror.com',
    'cdn.npmmirror.com',
    'registry.npm.taobao.org',
  },
  'SwiftURL': {'github.com', 'gitlab.com', 'bitbucket.org'},
};

/// Whether [host] serves the public packages of [ecosystem]. A lock file that
/// doesn't name a host means the default registry; Gradle files never do.
bool isPublicHost(Project project, String ecosystem, String? host) =>
    host == null ||
    (_publicHosts[ecosystem]?.contains(host) ?? true) ||
    project.config.packageMirrors.contains(host);

/// The host a hosted Dart package comes from: pubspec.lock's, or the one
/// pubspec.yaml asks for. Null when neither names one.
String? pubHost(Project project, String name) {
  var url = project.locked[name]?.url;
  if (url == null) {
    final spec = project.dependencies[name] ?? project.devDependencies[name];
    final hosted = spec is Map ? spec['hosted'] : null;
    url = (hosted is Map ? hosted['url'] : hosted)?.toString();
  }
  final host = url == null ? null : Uri.tryParse(url)?.host;
  return host == null || host.isEmpty ? null : host.toLowerCase();
}

/// Whether the Dart package [name] is on pub.dev as far as aegis can tell.
bool isPublicPubPackage(Project project, String name) =>
    !project.config.isPrivatePackage(name) &&
    isPublicHost(project, 'Pub', pubHost(project, name));
