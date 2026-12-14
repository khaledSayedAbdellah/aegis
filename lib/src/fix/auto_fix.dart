/// The rules `aegis fix` can fix by itself.
///
/// Only settings in configuration files, and only where one change is right
/// for every app. Dart, Kotlin and Swift code is never changed.
library;

import 'package:xml/xml.dart';

import '../project.dart';
import '../rules/android_rules.dart';
import '../rules/protection_rules.dart';
import '../security/xml_lines.dart';
import 'text_edit.dart';

/// Why the finding on [line], or every finding of the file when it is null,
/// is left for a person.
typedef FixProblem = ({int? line, String reason});

/// What a fix changes in one file.
typedef FileFix = ({List<TextEdit> edits, List<FixProblem> problems});

class AutoFix {
  const AutoFix(this.mayAffect, this.fix);

  /// What can stop working. Shown before anything is written.
  final String mayAffect;

  /// The change for the findings on [lines] of [file].
  final FileFix Function(ProjectFile file, Set<int> lines) fix;
}

/// By rule id.
const autoFixes = <String, AutoFix>{
  'AEG-A02': AutoFix(
      'users no longer get the app\'s data back after reinstalling it or on a '
      'new phone. If a library sets allowBackup too, the build asks for '
      'tools:replace="android:allowBackup".',
      _turnBackupOff),
  'AEG-A03': AutoFix(
      'http:// addresses stop working on Android 9 and later. If only a '
      'development server needs http, allow it in '
      'src/debug/AndroidManifest.xml.',
      _removeCleartext),
  'AEG-A07': AutoFix(
      'R8 can remove or rename classes that are only used by name '
      '(reflection, JSON models, some SDKs). Test a release build; keep such '
      'classes with rules in proguard-rules.pro.',
      _turnR8On),
  'AEG-P10': AutoFix(
      'Dart stack traces need the files in build/symbols to be readable: keep '
      'them for every release, in a folder of its own for each flavor. Code '
      'that compares runtimeType or class names as text can stop working.',
      _obfuscate),
};

FileFix _problem(String reason) =>
    (edits: const [], problems: [(line: null, reason: reason)]);

/// The `<application>` start tag of a manifest: its text, with and without
/// attribute values, and where it starts in the file.
class _Application {
  _Application._(this.element, this.start, this.tag);

  static _Application? of(ProjectFile manifest) {
    final XmlDocument xml;
    try {
      xml = XmlDocument.parse(manifest.text);
    } on XmlException {
      return null;
    }
    final element = firstElement(xml, 'application');
    final at = element == null ? null : xmlStartTag(manifest.text, element);
    return at == null
        ? null
        : _Application._(
            element!, at.start, manifest.text.substring(at.start, at.stop));
  }

  final XmlElement element;
  final int start;
  final String tag;

  /// The `android:` attribute [name], as [androidAttr] finds it: where it is
  /// in the file, with the space before it, and where its value is.
  ({String qualified, int start, int valueStart, int end})? attribute(
      String name) {
    for (final a in element.attributes) {
      if (a.name.local != name ||
          (a.name.prefix != 'android' && a.name.namespaceUri != androidNs)) {
        continue;
      }
      final m = RegExp('\\s+${RegExp.escape(a.name.qualified)}\\s*=\\s*')
          .firstMatch(blankAttributeValues(tag));
      if (m == null) return null;
      final quote = tag[m.end];
      return (
        qualified: a.name.qualified,
        start: start + m.start,
        valueStart: start + m.end + 1,
        end: start + tag.indexOf(quote, m.end + 1) + 1,
      );
    }
    return null;
  }

  /// The prefix of the Android namespace here, usually `android`.
  String? get androidPrefix {
    for (final e in [element, ...element.ancestors.whereType<XmlElement>()]) {
      for (final a in e.attributes) {
        if (a.name.prefix == 'xmlns' && a.value == androidNs) {
          return a.name.local;
        }
      }
    }
    return null;
  }

  /// Whether `tools:replace` names the attribute [qualified]. The build then
  /// fails when the attribute is not there.
  bool replaces(String qualified) => element.attributes.any((a) =>
      a.name.local == 'replace' &&
      a.name.prefix != null &&
      a.value.split(',').any((v) => v.trim() == qualified));
}

FileFix _turnBackupOff(ProjectFile manifest, Set<int> lines) {
  final app = _Application.of(manifest);
  if (app == null) return _problem('its <application> cannot be read');
  final set = app.attribute('allowBackup');
  if (set != null) {
    final value = manifest.text.substring(set.valueStart, set.end - 1);
    return value == 'true'
        ? (
            edits: [TextEdit(set.valueStart, set.end - 1, 'false')],
            problems: const []
          )
        : _problem('allowBackup comes from "$value"; set it to false there');
  }
  final prefix = app.androidPrefix;
  if (prefix == null) return _problem('it does not declare xmlns:android');
  // On a line of its own when the other attributes are.
  final name = RegExp(r'^<[^\s/>]+').firstMatch(app.tag)!;
  final space = RegExp(r'\s+(?=[^\s/>])').matchAsPrefix(app.tag, name.end);
  return (
    edits: [
      TextEdit.insert(app.start + name.end,
          '${space?[0] ?? ' '}$prefix:allowBackup="false"')
    ],
    problems: const []
  );
}

FileFix _removeCleartext(ProjectFile manifest, Set<int> lines) {
  final app = _Application.of(manifest);
  final set = app?.attribute('usesCleartextTraffic');
  if (set == null) return _problem('its <application> cannot be read');
  return (
    edits: [
      app!.replaces(set.qualified)
          ? TextEdit(set.valueStart, set.end - 1, 'false')
          : TextEdit(set.start, set.end, '')
    ],
    problems: const []
  );
}

FileFix _turnR8On(ProjectFile gradle, Set<int> lines) {
  final release = releaseBuildType(gradle.text);
  if (release == null) return _problem('its release build type is not found');
  return (
    edits: [
      for (final m in minifyDisabled.allMatches(release.body))
        TextEdit(release.offset + m.end - 'false'.length,
            release.offset + m.end, 'true')
    ],
    problems: const []
  );
}

FileFix _obfuscate(ProjectFile script, Set<int> lines) {
  final edits = <TextEdit>[];
  final problems = <FixProblem>[];
  for (final c in releaseBuildCommands(script)) {
    if (!lines.contains(c.line) || c.command.contains('--obfuscate')) continue;
    if (c.command.contains('--analyze-size')) {
      problems.add((
        line: c.line,
        reason: 'Flutter does not allow --analyze-size together with '
            '--split-debug-info'
      ));
      continue;
    }
    edits.add(TextEdit.insert(
        c.optionsAt,
        c.command.contains('--split-debug-info')
            ? ' --obfuscate'
            : ' --obfuscate --split-debug-info=build/symbols'));
  }
  return (edits: edits, problems: problems);
}
