/// What a rule page shows besides the rule's own texts.
library;

import 'package:aegis/aegis.dart' show Bilingual;

/// A project that aegis reports, and the same project fixed.
///
/// The first file of [bad] is where the rule reports, and both projects also
/// hold [shared] and a `pubspec.yaml` that depends on Flutter (unless one of
/// them has its own). test/rule_pages_test.dart audits both: [bad] must be
/// reported, [good] must pass.
class RuleExample {
  const RuleExample({
    required this.bad,
    required this.good,
    this.shared = const {},
    this.lineComment = true,
  });

  /// Path -> content of the files that make the rule report.
  final Map<String, String> bad;

  /// The same files written so that the rule passes.
  final Map<String, String> good;

  /// Files both projects need, such as the manifest a Gradle rule reads.
  final Map<String, String> shared;

  /// Whether an `aegis:ignore` comment on the reported line hides the
  /// finding. False when the finding has no line, as for a missing setting.
  final bool lineComment;
}

/// The page of a rule that has no code to show: one that reads a built APK
/// or IPA, watches the running app, or lists facts.
class RuleNote {
  const RuleNote(this.how, {this.seeAlso});

  /// How aegis finds the problem.
  final Bilingual how;

  /// A rule with an example of the same problem in the source.
  final String? seeAlso;
}

/// A rule that was removed. Its page stays, so old reports keep a working
/// link.
class RetiredRule {
  const RetiredRule(
      {required this.id,
      required this.title,
      required this.version,
      this.replacedBy});

  final String id;
  final Bilingual title;

  /// The aegis version that removed it, such as `3.0.0`.
  final String version;

  /// The rule that checks the same thing now, if any.
  final String? replacedBy;
}
