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

final _comment = RegExp(r'aegis\s*:\s*ignore(-file)?\s+([A-Za-z0-9_\-, ]+)');

/// The first `aegis:ignore` comment in [text]: the rule ids it names, upper
/// case, whether it is `aegis:ignore-file`, and its options. Null when [text]
/// has none. Only whole ids after `aegis:ignore` count: `X-FOO-BAR` does not
/// name `X-FOO`, and an id in the words after the ids is only text.
({Set<String> ids, bool wholeFile, IgnoreNote note})? parseIgnoreComment(
    String text) {
  final m = _comment.firstMatch(text);
  if (m == null) return null;
  // The pattern ends at the first `:`, so a reason adds no ids.
  final named = m[2]!;
  final options = parseIgnoreOptions(text.substring(m.end - named.length));
  return (
    ids: named
        .split(RegExp(r'[,\s]+'))
        .map((s) => s.trim().toUpperCase())
        .where((s) => s.startsWith('AEG-') || s.startsWith('X-'))
        .toSet(),
    wholeFile: m[1] != null,
    note: options?.note ?? const IgnoreNote(),
  );
}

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

/// Files where an `aegis:ignore` comment is an XML comment.
const xmlExtensions = {'.xml', '.plist', '.entitlements', '.xcprivacy'};

/// The line (from 1) where the tag that [line] starts in begins, when [line]
/// starts inside an XML tag written on several lines. XML allows no comment
/// inside a tag, so the comment of an attribute on a later line goes above
/// the tag. Null when [line] starts outside a tag.
int? xmlTagStart(List<String> lines, int line) {
  var at = 1;
  int? tag;
  String? quote;
  var comment = false, cdata = false;
  for (var n = 0; n < line - 1 && n < lines.length; n++, at++) {
    final text = lines[n];
    for (var i = 0; i < text.length; i++) {
      if (comment) {
        if (text.startsWith('-->', i)) {
          comment = false;
          i += 2;
        }
      } else if (cdata) {
        if (text.startsWith(']]>', i)) {
          cdata = false;
          i += 2;
        }
      } else if (tag != null) {
        final c = text[i];
        if (quote != null) {
          if (c == quote) quote = null;
        } else if (c == '"' || c == "'") {
          quote = c;
        } else if (c == '>') {
          tag = null;
        }
      } else if (text.startsWith('<!--', i)) {
        comment = true;
        i += 3;
      } else if (text.startsWith('<![CDATA[', i)) {
        cdata = true;
        i += 8;
      } else if (text[i] == '<') {
        tag = at;
      }
    }
  }
  return tag;
}
