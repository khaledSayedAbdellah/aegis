/// Finds the string literal behind a name: `Key.fromUtf8(_key)` is as
/// hardcoded as `Key.fromUtf8('...')`.
///
/// Names are looked up the way Dart does, from the inside out: locals set
/// before the use, members of the class around it, the library, and what the
/// library imports. A name that can't be followed for certain has no literal:
/// a parameter, a value read at run time, a field that is set again, two
/// declarations.
library;

import 'package:path/path.dart' as p;

import '../dart_scanner.dart';
import 'debug_guard.dart' show enclosingBrackets, isTypeBody;

/// The string literal at token [index] of [file], declared as [name].
typedef NamedLiteral = ({DartFile file, int index, String name});

/// Where a name is declared. [value] is the first token of its value, null
/// when the code doesn't say what the value is.
typedef _Declared = ({DartFile file, int? value});

class DartConstants {
  /// [package] is the app's own name: `package:app/a.dart` is `lib/a.dart`.
  DartConstants(Iterable<DartFile> files, {required this.package})
      : _files = {for (final f in files) f.path: f};

  final String package;
  final Map<String, DartFile> _files;
  final Map<DartFile, Set<DartFile>> _libraries = {}, _imported = {};

  /// The literal that tokens [start] to [end] of [f] stand for when they are
  /// a name: `x`, `this.x`, `Class.x`, `prefix.x` or `prefix.Class.x`.
  NamedLiteral? literal(DartFile f, int start, int end) =>
      _follow(f, start, end, 4);

  /// Through at most [hops] names, such as `Env.key`, which is `_Env.key`.
  NamedLiteral? _follow(DartFile f, int start, int end, int hops) {
    final names = _nameParts(f, start, end);
    if (names == null || hops == 0) return null;
    final name = names.last;
    final found = switch (names) {
      [_] => _lookUp(f, name, start),
      ['this', _] => _field(f, name, start),
      [final owner, _] || [_, final owner, _] => _member(f, owner, name, start),
      _ => null,
    };
    final value = found?.value;
    if (found == null || value == null) return null;
    final file = found.file;
    if (value >= file.tokens.length) return null; // The file stops at `k =`.
    var last = value;
    while (last + 1 < file.tokens.length &&
        !file.tokens[last + 1].isPunct(';') &&
        !file.tokens[last + 1].isPunct(',')) {
      last++;
    }
    // Strings side by side are one string.
    final tokens = file.tokens.sublist(value, last + 1);
    if (!tokens.every((t) => t.isString)) {
      return _follow(file, value, last, hops - 1);
    }
    if (tokens.any((t) => t.interpolated) ||
        tokens.every((t) => (t.value ?? '').isEmpty)) {
      return null;
    }
    return (file: file, index: value, name: name);
  }

  /// `a`, `a.b` or `a.b.c` as a list, null for any other code.
  static List<String>? _nameParts(DartFile f, int start, int end) {
    if (start > end || (end - start).isOdd) return null;
    final names = <String>[];
    for (var i = start; i <= end; i++) {
      final t = f.tokens[i];
      if ((i - start).isOdd ? !t.isPunct('.') : !t.isIdent) return null;
      if (t.isIdent) names.add(t.text);
    }
    return names;
  }

  /// What the plain name [name] means at token [use].
  _Declared? _lookUp(DartFile f, String name, int use) {
    final around = enclosingBrackets(f);
    var at = use;
    while (true) {
      final scope = around[at];
      if (_bound(f, name, scope, at)) return (file: f, value: null);
      if (scope < 0) break;
      if (f.tokens[scope].isPunct('{')) {
        final found = isTypeBody(f, scope)
            ? _declaredIn(f, name, scope)
            : _local(f, name, scope, at);
        if (found != null) return found;
      }
      at = scope;
    }
    return _declaredIn(f, name, -1) ?? _elsewhere(f, name);
  }

  /// `this.name`: a member of the class around [use].
  static _Declared? _field(DartFile f, String name, int use) {
    final around = enclosingBrackets(f);
    for (var scope = around[use]; scope >= 0; scope = around[scope]) {
      if (isTypeBody(f, scope)) return _declaredIn(f, name, scope);
    }
    return null;
  }

  /// `owner.name` at token [use], where [owner] is an import prefix or a type.
  _Declared? _member(DartFile f, String owner, String name, int use) {
    if (_prefixes(f).contains(owner)) {
      // `(c) => c.name` with `import '...' as c`: another `c`.
      return _lookUp(f, owner, use) == null ? _elsewhere(f, name) : null;
    }
    final files = {
      ..._libraryOf(f),
      if (!owner.startsWith('_')) ..._importsOf(f),
    };
    return _only(f, [
      for (final g in files)
        for (final body in _bodiesOf(g, owner)) _declaredIn(g, name, body)
    ]);
  }

  /// [name] at the top level of the other files [f] sees.
  _Declared? _elsewhere(DartFile f, String name) => _only(f, [
        for (final g in {
          ..._libraryOf(f),
          if (!name.startsWith('_')) ..._importsOf(f),
        })
          if (g != f) _declaredIn(g, name, -1)
      ]);

  /// The one declaration in [found]. With two, which one counts is unknown.
  static _Declared? _only(DartFile f, List<_Declared?> found) {
    final all = found.nonNulls.toList();
    if (all.length > 1) return (file: f, value: null);
    return all.firstOrNull;
  }

  /// Whether the code that leads to token [at], directly inside the bracket
  /// [scope], gives [name] a value of its own: a parameter (`(k) => ...`,
  /// `f(String k) {`), `for (final k in keys)`, `catch (k)`, `case final k`.
  static bool _bound(DartFile f, String name, int scope, int at) {
    // Between members, a comma only separates the parts of one of them.
    final members = scope < 0 || isTypeBody(f, scope);
    for (var i = at - 1; i > scope; i--) {
      final t = f.tokens[i];
      if (t.isPunct(';') || (t.isPunct(',') && !members)) break;
      // A block ends the statement, `case {'k': final k}:` does not.
      final next = f.tokens[i + 1];
      if (t.isPunct('}') && !next.isPunct(':') && !next.isPunct('=>')) break;
      final open = f.matchOf(i);
      if (open == null) continue;
      if (_groupBinds(f, name, open, i, members: members)) return true;
      i = open;
    }
    return false;
  }

  /// Whether the group from [open] to [close], before a use of [name],
  /// declares it.
  static bool _groupBinds(DartFile f, String name, int open, int close,
      {required bool members}) {
    final keyword = f.at(open - 1)?.text;
    var next = close + 1;
    while (const {'async', 'sync', '*'}.contains(f.at(next)?.text)) {
      next++;
    }
    final after = f.at(next);
    final parameters =
        !const {'if', 'while', 'switch', 'for'}.contains(keyword) &&
            after != null &&
            (after.isPunct('=>') ||
                after.isPunct('{') ||
                members && after.isPunct(':'));
    // `for (final (a, name) in pairs)`, `for (var i = 0, name = f(); ...)`.
    var loop = keyword == 'for';
    for (var i = open + 1; i < close; i++) {
      final t = f.tokens[i];
      if (t.isPunct(';') || t.isIdent && t.text == 'in') loop = false;
      if (!t.isIdent || t.text != name) continue;
      // `E(this.k)` and `E(super.k)` are parameters, `x.k` is not.
      if (!_isName(f, i, name) &&
          !const {'this', 'super'}.contains(f.at(i - 2)?.text)) {
        continue;
      }
      if (parameters || loop || _declares(f, i)) return true;
    }
    return false;
  }

  /// What the code before [at] in the block [scope] leaves in [name]: its
  /// last declaration or assignment counts.
  static _Declared? _local(DartFile f, String name, int scope, int at) {
    final around = enclosingBrackets(f);
    _Declared? last;
    for (var i = scope + 1; i < at; i++) {
      if (!_isName(f, i, name)) continue;
      if (around[i] != scope) {
        if (_inPattern(f, i, scope)) last = (file: f, value: null);
        continue;
      }
      final next = f.at(i + 1);
      if (next != null && next.isPunct('=')) {
        last = (file: f, value: i + 2);
      } else if (_declares(f, i) || _sets(next) || _listed(f, i)) {
        last = (file: f, value: null);
      }
    }
    return last;
  }

  /// Whether token [i] is in a pattern of the block [scope] that takes a
  /// value apart: `final (a, name) = pair;`, `[a, name] = list;`.
  static bool _inPattern(DartFile f, int i, int scope) {
    final around = enclosingBrackets(f);
    var group = around[i];
    while (around[group] > scope) {
      group = around[group];
    }
    if (!(f.at(f.matchOf(group)! + 1)?.isPunct('=') ?? false)) return false;
    // Not `map[name] = value`.
    final before = f.at(group - 1);
    return !f.tokens[group].isPunct('[') ||
        before == null ||
        before.kind == TokKind.punct &&
            !before.isPunct(']') &&
            !before.isPunct(')') ||
        before.text == 'final' ||
        before.text == 'var';
  }

  /// The member [name] of the type with the body [scope], or the top-level
  /// one for -1.
  static _Declared? _declaredIn(DartFile f, String name, int scope) {
    final end = scope < 0 ? f.tokens.length : f.matchOf(scope) ?? 0;
    int? found;
    for (var i = scope + 1; i < end; i++) {
      final close = f.matchOf(i);
      if (close != null && close > i) {
        i = close;
        continue;
      }
      if (const {'import', 'export'}.contains(f.tokens[i].text) &&
          (f.at(i + 1)?.isString ?? false)) {
        while (i < end && !f.tokens[i].isPunct(';')) {
          i++;
        }
        continue;
      }
      if (!_isName(f, i, name)) continue;
      if (!_declares(f, i) && !(f.at(i - 1)?.isPunct(',') ?? false)) continue;
      if (!const {'=', ';', ',', '(', '=>', '{'}.contains(f.at(i + 1)?.text)) {
        continue;
      }
      if (found != null) return (file: f, value: null);
      found = i;
    }
    if (found == null) return null;
    final getter = f.at(found - 1)?.text == 'get';
    final known = f.at(found + 1)!.isPunct(getter ? '=>' : '=') &&
        (getter || _isFixed(f, found) || !_setAgain(f, name, found, scope));
    return (file: f, value: known ? found + 2 : null);
  }

  /// Whether the declaration of the name at [i] is `const` or `final`.
  static bool _isFixed(DartFile f, int i) {
    for (var k = i - 1; k >= 0; k--) {
      final t = f.tokens[k];
      if (t.isPunct(';') || t.isPunct('{') || t.isPunct('}')) return false;
      if (t.isIdent && (t.text == 'const' || t.text == 'final')) return true;
    }
    return false;
  }

  /// Whether the file gives the variable declared at [declared], directly
  /// inside [scope], another value: `name = ...`, `this.name = ...`, or a
  /// constructor with `this.name`.
  static bool _setAgain(DartFile f, String name, int declared, int scope) {
    final around = enclosingBrackets(f);
    for (var i = 0; i < f.tokens.length; i++) {
      final t = f.tokens[i];
      if (i == declared || !t.isIdent || t.text != name) continue;
      if (_sets(f.at(i + 1)) && !_declares(f, i)) return true;
      if (f.at(i - 1)?.text != '.' || f.at(i - 2)?.text != 'this') continue;
      var group = around[i];
      while (group > scope && around[group] != scope) {
        group = around[group];
      }
      if (group > scope && f.tokens[group].isPunct('(')) return true;
    }
    return false;
  }

  static bool _sets(Tok? t) =>
      t != null &&
      t.kind == TokKind.punct &&
      const {'=', '??=', '+='}.contains(t.text);

  /// Whether token [i] is [name] on its own, not `x.name`.
  static bool _isName(DartFile f, int i, String name) {
    final t = f.tokens[i];
    if (!t.isIdent || t.text != name) return false;
    final before = f.at(i - 1);
    return before == null ||
        !(before.isPunct('.') || before.isPunct('?.') || before.isPunct('..'));
  }

  /// Whether the name at token [i] is being declared: a type, `final`, `var`,
  /// `const` or `get` stands before it.
  static bool _declares(DartFile f, int i) {
    final before = f.at(i - 1);
    if (before == null) return false;
    // `List<String> k` and `String? k`, not `a > k` and `a ? k : b`.
    if (before.isPunct('>') || before.isPunct('?')) {
      return f.at(i - 2)?.end == before.offset;
    }
    return before.isIdent && !_notTypes.contains(before.text);
  }

  /// `String a, name;`: declared with others before it, without a value.
  static bool _listed(DartFile f, int i) =>
      (f.at(i - 1)?.isPunct(',') ?? false) &&
      const {',', ';'}.contains(f.at(i + 1)?.text);

  static const _notTypes = {
    'return', 'await', 'yield', 'throw', 'in', 'case', 'when', 'else', 'do', //
  };

  /// The bodies of the types called [type] in [f].
  static Iterable<int> _bodiesOf(DartFile f, String type) sync* {
    for (var i = 0; i < f.tokens.length; i++) {
      final close = f.matchOf(i);
      if (close != null && close > i) {
        i = close;
        continue;
      }
      final t = f.tokens[i];
      if (!t.isIdent || t.text != type) continue;
      final before = f.at(i - 1)?.text;
      if (!const {'class', 'mixin', 'enum', 'extension'}.contains(before)) {
        continue;
      }
      for (var k = i + 1; k < f.tokens.length; k++) {
        if (f.tokens[k].isPunct(';')) break;
        if (f.tokens[k].isPunct('{')) {
          if (f.matchOf(k) != null) yield k;
          break;
        }
      }
    }
  }

  /// [f], the library it is a part of, and that library's parts.
  Set<DartFile> _libraryOf(DartFile f) => _libraries[f] ??= () {
        final main = _partOf[f] ?? f;
        return {f, main, ..._named(main, 'part')};
      }();

  /// The library of each part. `part of` may give only its name.
  late final Map<DartFile, DartFile> _partOf = {
    for (final g in _files.values)
      for (final part in _named(g, 'part')) part: g
  };

  /// The files that the library of [f] imports, and what those export.
  Set<DartFile> _importsOf(DartFile f) => _imported[f] ??= () {
        final seen = <DartFile>{};
        final next = [
          for (final g in _libraryOf(f)) ..._named(g, 'import'),
        ];
        while (next.isNotEmpty) {
          final g = next.removeLast();
          if (!seen.add(g)) continue;
          next
            ..addAll(_named(g, 'export'))
            ..addAll(_named(g, 'part'));
        }
        return seen;
      }();

  /// The project files that the [keyword] directives of [f] name: `import`,
  /// `export` or `part`.
  List<DartFile> _named(DartFile f, String keyword) => [
        for (final (_, uri) in _directives(f, keyword))
          if (_fileAt(f, uri) case final g?) g
      ];

  /// The names after `as` in the imports of the library of [f].
  Set<String> _prefixes(DartFile f) => {
        for (final g in _libraryOf(f))
          for (final (i, _) in _directives(g, 'import'))
            if (g.at(i + 1)?.text == 'as') g.at(i + 2)?.text ?? ''
      };

  /// Every string of the [keyword] directives of [f], with its token index.
  static Iterable<(int, String)> _directives(DartFile f, String keyword) sync* {
    for (var i = 0; i + 1 < f.tokens.length; i++) {
      final close = f.matchOf(i);
      if (close != null && close > i) {
        i = close;
        continue;
      }
      if (f.tokens[i].text != keyword || !f.tokens[i + 1].isString) continue;
      // More than one with `import 'a.dart' if (dart.library.io) 'b.dart';`.
      for (i++; i < f.tokens.length && !f.tokens[i].isPunct(';'); i++) {
        final t = f.tokens[i];
        if (t.isString) yield (i, t.value ?? '');
      }
    }
  }

  /// The project file that [uri], written in [from], points to.
  DartFile? _fileAt(DartFile from, String uri) {
    final own = 'package:$package/';
    if (uri.startsWith(own)) return _files['lib/${uri.substring(own.length)}'];
    if (uri.contains(':')) return _files[uri];
    return _files[
        p.posix.normalize(p.posix.join(p.posix.dirname(from.path), uri))];
  }
}
