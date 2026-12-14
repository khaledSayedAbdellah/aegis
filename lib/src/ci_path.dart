/// Where the audited project is inside its git repository.
library;

import 'dart:convert';
import 'dart:io';

/// The path from the repository's root to [project], with a slash at the
/// end, e.g. `apps/shop/`. Empty when the project is the root, is not in a
/// repository, or git is missing.
///
/// Findings have paths relative to the project; GitLab and Bitbucket need
/// them relative to the repository.
String repositoryPrefix(String project) {
  try {
    final r = Process.runSync(
        'git', ['-C', project, 'rev-parse', '--show-prefix'],
        stdoutEncoding: utf8, stderrEncoding: utf8);
    return r.exitCode == 0 ? (r.stdout as String).trim() : '';
  } on ProcessException {
    return '';
  }
}

/// Whether [file] is a file of the repository: not one of a package
/// (`package:...`) or inside an artifact (`app.apk!/...`).
bool isRepositoryFile(String? file) =>
    file != null && !file.startsWith('package:') && !file.contains('!/');
