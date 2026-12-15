/// What a rule that reads the main AndroidManifest.xml says when it has
/// none to read.
library;

import '../l10n/messages.g.dart';
import '../project.dart';
import 'rule.dart';

/// Not applicable without an Android app; otherwise incomplete, because a
/// manifest that can't be read is not one without problems. Null when the
/// manifest can be read. AEG-A01 decided this first; every rule that reads
/// the manifest says the same.
RuleCheck? unreadableManifest(Project project) {
  final m = project.androidManifest;
  if (m == null && !project.hasAndroid) {
    return RuleCheck.notApplicable('No Android project');
  }
  if (m == null && project.isFlutterPlugin) {
    return RuleCheck.notApplicable('A Flutter plugin has no Android app');
  }
  if (m == null ||
      project.androidManifestXml?.rootElement.name.local != 'manifest') {
    return RuleCheck.incompleteLocalized(
        En.androidManifestUnreadable, Ar.androidManifestUnreadable);
  }
  return null;
}
