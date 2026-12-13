/// `until:` and `reason:` of an `aegis:ignore` comment or an `ignore:` entry.
library;

import 'model.dart';

// The quotes also as phones and word processors write them.
final _reason = RegExp(
    r'''(?:^|\s)reason\s*:\s*(?:"([^"]*)"|'([^']*)'|[“”]([^“”]*)[“”])''');
final _plainReason = RegExp(r'(?:^|\s)reason\s*:\s*(.*)$');

// `until: the server is ready` is a sentence, as it was before this option
// existed. `until:soon`, `until: 2027-13-01` and an empty `until:` are dates
// that went wrong.
final _until = RegExp(r'(?:^|\s)until\s*:(?:\s*(\d\S*)|(\S+)|\s*$)');
final _date = RegExp(r'^(\d{4})-(\d{2})-(\d{2})$');

/// Reads the options in [comment], the text after `aegis:ignore`. Returns
/// null when it has none, and the text before the first one: what names the
/// rules. A rule id inside a reason is not an id to hide.
({IgnoreNote note, String ids})? parseIgnoreOptions(String comment) {
  var text = comment.split('\n').first;
  final close = RegExp(r'\*/|-->').firstMatch(text);
  if (close != null) text = text.substring(0, close.start);

  var ids = text.length;
  void startsAt(int at) => ids = at < ids ? at : ids;

  String? reason;
  final quoted = _reason.firstMatch(text);
  if (quoted != null) {
    startsAt(quoted.start);
    reason = quoted[1] ?? quoted[2] ?? quoted[3];
    // A date inside the quotes is part of the reason.
    text = text.replaceRange(
        quoted.start, quoted.end, ' ' * (quoted.end - quoted.start));
  }

  DateTime? until;
  String? badDate;
  final end = _until.firstMatch(text);
  if (end != null) {
    startsAt(end.start);
    final written =
        (end[1] ?? end[2] ?? '').replaceFirst(RegExp(r'[,;.]+$'), '');
    until = parseIsoDay(written);
    if (until == null) badDate = written;
    text = text.replaceRange(end.start, end.end, ' ' * (end.end - end.start));
  }

  if (quoted == null) {
    final plain = _plainReason.firstMatch(text);
    if (plain != null) {
      startsAt(plain.start);
      reason = plain[1];
    }
  }

  reason = reason?.replaceAll(RegExp(r'[\x00-\x1f\x7f\s]+'), ' ').trim();
  if (reason != null && reason.isEmpty) reason = null;
  if (end == null && quoted == null && reason == null) return null;
  return (
    note: IgnoreNote(until: until, badDate: badDate, reason: reason),
    ids: comment.split('\n').first.substring(0, ids),
  );
}

/// A real `YYYY-MM-DD` day, or null: 2027-02-30 is not one.
DateTime? parseIsoDay(String text) {
  final m = _date.firstMatch(text);
  if (m == null) return null;
  final day = DateTime(int.parse(m[1]!), int.parse(m[2]!), int.parse(m[3]!));
  return isoDay(day) == text ? day : null;
}
