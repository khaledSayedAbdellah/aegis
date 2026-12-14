/// Small changes to a text file, and how they look to the person who has to
/// agree to them.
library;

import '../util.dart';

/// Replaces the text from [start] to [end] with [text].
class TextEdit {
  const TextEdit(this.start, this.end, this.text);
  const TextEdit.insert(int at, this.text)
      : start = at,
        end = at;

  final int start;
  final int end;
  final String text;
}

/// In the order of the file. An insertion comes before a change that starts at
/// the same place.
List<TextEdit> _inOrder(List<TextEdit> edits) => [...edits]..sort((a, b) =>
    a.start != b.start ? a.start.compareTo(b.start) : a.end.compareTo(b.end));

/// [text] with [edits] made. Everything else stays as it is. Throws a
/// [StateError] when two edits change the same text.
String applyEdits(String text, List<TextEdit> edits) {
  final out = StringBuffer();
  var at = 0;
  for (final e in _inOrder(edits)) {
    if (e.start < at) throw StateError('Two changes touch the same text.');
    out
      ..write(text.substring(at, e.start))
      ..write(e.text);
    at = e.end;
  }
  out.write(text.substring(at));
  return out.toString();
}

/// Lines that change, starting at [line] (1-based) of the old text.
class DiffHunk {
  DiffHunk(this.line, this.removed, this.added);
  final int line;
  final List<String> removed;
  final List<String> added;
}

/// The lines [edits] change in [text].
List<DiffHunk> diffOf(String text, List<TextEdit> edits) {
  // Edits on the same lines are shown together.
  final groups = <({int start, int end, List<TextEdit> edits})>[];
  for (final e in _inOrder(edits)) {
    final start = e.start == 0 ? 0 : text.lastIndexOf('\n', e.start - 1) + 1;
    final newline = text.indexOf('\n', e.end);
    final end = newline < 0 ? text.length : newline;
    if (groups.isNotEmpty && start <= groups.last.end) {
      final last = groups.removeLast();
      groups.add((start: last.start, end: end, edits: [...last.edits, e]));
    } else {
      groups.add((start: start, end: end, edits: [e]));
    }
  }
  final out = <DiffHunk>[];
  for (final g in groups) {
    final before = text.substring(g.start, g.end);
    final after = applyEdits(before, [
      for (final e in g.edits)
        TextEdit(e.start - g.start, e.end - g.start, e.text)
    ]);
    final removed = before.split('\n'), added = after.split('\n');
    var line = lineAt(text, g.start);
    while (removed.isNotEmpty &&
        added.isNotEmpty &&
        removed.first == added.first) {
      removed.removeAt(0);
      added.removeAt(0);
      line++;
    }
    while (
        removed.isNotEmpty && added.isNotEmpty && removed.last == added.last) {
      removed.removeLast();
      added.removeLast();
    }
    if (removed.isNotEmpty || added.isNotEmpty) {
      out.add(DiffHunk(line, removed, added));
    }
  }
  return out;
}
