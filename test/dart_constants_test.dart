import 'dart:math';

import 'package:aegis/src/dart_scanner.dart';
import 'package:aegis/src/rules/dart_constants.dart';
import 'package:test/test.dart';

/// The literal behind the argument of the first `use(...)` in lib/a.dart, as
/// `file:line name`, or null.
String? behind(String code, [Map<String, String> others = const {}]) {
  final files = {
    for (final MapEntry(:key, :value)
        in {'lib/a.dart': code, ...others}.entries)
      key: DartFile(key, value)
  };
  final f = files['lib/a.dart']!;
  final call = f.calls({'use'}).first;
  final arg = f.args(call.open).first;
  final found = DartConstants(files.values, package: 'app')
      .literal(f, arg.start, arg.end);
  if (found == null) return null;
  final (:file, :index, :name) = found;
  return '${file.path}:${file.lineOfToken(index)} $name';
}

void main() {
  group('in one file', () {
    test('a top-level constant, before or after the use', () {
      expect(behind("const k = 'x';\nvoid f() => use(k);"), 'lib/a.dart:1 k');
      expect(behind("void f() => use(k);\nfinal k = 'x';"), 'lib/a.dart:2 k');
      expect(behind("const String k =\n    'x';\nfinal a = use(k);"),
          'lib/a.dart:2 k');
      expect(behind("const a = 1, k = 'x', b = 2;\nfinal c = use(k);"),
          'lib/a.dart:1 k');
      expect(
          behind("const k = 'one '\n    'two';\nf() => use(k);"), //
          'lib/a.dart:1 k');
    });

    test('a member of the class around the use', () {
      expect(behind("""
class A {
  void f() {
    if (true) {
      use(_k);
    }
  }
  static const _k = 'x';
}
"""), 'lib/a.dart:7 _k');
      expect(behind("class A {\n  final k = 'x';\n  f() => use(this.k);\n}"),
          'lib/a.dart:2 k');
      expect(behind("class A {\n  static const k = 'x';\n}\nf() => use(A.k);"),
          'lib/a.dart:2 k');
      expect(
          behind("class A {\n  String get k => 'x';\n  f() => use(k);\n}"), //
          'lib/a.dart:2 k');
      expect(behind("mixin M {\n  final k = 'x';\n  f() { use(k); }\n}"),
          'lib/a.dart:2 k');
      expect(
          behind("class A {\n  static final k = 'x', v = use(k);\n}"), //
          'lib/a.dart:2 k');
    });

    test('a local variable: the last value before the use', () {
      expect(behind("f() {\n  final k = 'x';\n  use(k);\n}"), 'lib/a.dart:2 k');
      expect(behind("f() {\n  var k = 'x';\n  k = 'y';\n  use(k);\n}"),
          'lib/a.dart:3 k');
      expect(behind("f() {\n  var k = 'x';\n  k = g();\n  use(k);\n}"), isNull);
      expect(
          behind("f() {\n  var k = 'x';\n  k += g();\n  use(k);\n}"), isNull);
      expect(
          behind("f() {\n  var k = 'x';\n  k ??= g();\n  use(k);\n}"), isNull);
      // Still hardcoded when nothing else is found.
      expect(
          behind("f() {\n  var k = 'x';\n  if (a) { k = g(); }\n  use(k);\n}"),
          'lib/a.dart:2 k');
      expect(behind("f() {\n  String k;\n  k = 'x';\n  use(k);\n}"),
          'lib/a.dart:3 k');
      expect(
          behind("f() {\n  String k;\n  init(() { k = 'x'; });\n  use(k);\n}"),
          isNull);
      // Set after the use.
      expect(behind("f() {\n  use(k);\n  k = 'x';\n}"), isNull);
    });

    test('through other names, but not in circles', () {
      expect(
          behind("const a = 'x';\nconst b = a;\nconst k = b;\nf() => use(k);"),
          'lib/a.dart:1 a');
      expect(
          behind("class _E {\n  static const k = 'x';\n}\n"
              'class E {\n  static const k = _E.k;\n}\nf() => use(E.k);'),
          'lib/a.dart:2 k');
      expect(behind('final a = b;\nfinal b = a;\nf() => use(a);'), isNull);
    });

    test('the nearest declaration wins', () {
      const top = "const k = 'top';\n";
      expect(
          behind("$top"
              "class A {\n  static const k = 'x';\n  f() => use(k);\n}"),
          'lib/a.dart:3 k');
      expect(behind("${top}f() {\n  final k = 'x';\n  use(k);\n}"),
          'lib/a.dart:3 k');
      // Another class, or another function.
      expect(
          behind("$top"
              "class A {\n  static const k = 'x';\n}\nf() => use(k);"),
          'lib/a.dart:1 k');
      expect(behind("${top}g() {\n  final k = 'x';\n}\nf() => use(k);"),
          'lib/a.dart:1 k');
    });
  });

  group('no literal', () {
    const top = "const k = 'top';\n";

    // `#` is the name that the code declares: `k` hides the constant, and with
    // any other name the constant is found.
    void hides(List<String> codes) {
      for (final code in codes) {
        expect(behind('$top${code.replaceAll('#', 'k')}'), isNull,
            reason: code);
        expect(behind('$top${code.replaceAll('#', 'z')}'), 'lib/a.dart:1 k',
            reason: code);
      }
    }

    test('a parameter hides the constant', () {
      hides([
        'f(String #) => use(k);',
        'f(String #) { use(k); }',
        'f({required String #}) { if (a) { use(k); } }',
        "f([String # = 'x']) async { use(k); }",
        'f(#) async { use(k); }',
        'f(#) sync* { use(k); }',
        'f(String #) => g(() { h(); }).then(() => use(k));',
        'final f = (#) => use(k);',
        'final f = (#) { use(k); };',
        'f() => all.map((#) => use(k));',
        'f() => all.map((a, #) => g(a, use(k)));',
        'f(#) => all.map((a) => use(k));',
        'f(#) { all.map((a) { return use(k); }); }',
        'class A { A(this.#); final String #; f() => use(k); }',
        'class A { A(#) : v = use(k); }',
        'class A { A(this.#) : v = use(k); }',
        'class A { A(super.#) : v = use(k); }',
        'class A { A(String #) : a = 1, b = 2 { use(k); } }',
        'class A { set v(String #) { use(k); } }',
        'f() { try { g(); } catch (#) { use(k); } }',
        'f() { try { g(); } on E catch (e, #) { use(k); } }',
      ]);
    });

    test('a loop or a pattern gives the name another value', () {
      hides([
        'f() { for (final # in all) { use(k); } }',
        'f() { for (final (a, #) in all) { use(k); } }',
        'f() { for (final MapEntry(:#) in all) use(k); }',
        'f() { for (final MapEntry(key: #, value: v) in all) use(k); }',
        'f() { for (var # = g(); ok; h()) { use(k); } }',
        'f() { for (var i = 0, # = g(); ok; i++) use(k); }',
        'f() { for (final # in all) use(k); }',
        'f() { for (String # in all) use(k); }',
        'f() async { await for (final # in all) { use(k); } }',
        'final v = [for (final # in all) use(k)];',
        'f() { if (a case final #) { use(k); } }',
        'f() { if (a case String #) use(k); }',
        'f() { if (a case B(:final #)) { use(k); } }',
        'f() { final (a, #) = pair; use(k); }',
        'f() { final {"k": #} = map; use(k); }',
        'f() { final B(:#) = b; use(k); }',
        'f() { final B(v: #) = b; use(k); }',
        'f() { var [a, #] = list; use(k); }',
        'f() { final [a, #] = list; use(k); }',
        'f() { final (a, (b, #)) = pairs; use(k); }',
        'f() { String #; (a, #) = pair; use(k); }',
        'f() { [a, #] = list; use(k); }',
        'f() { switch (a) { case B(v: String #): use(k); } }',
        'f() { switch (a) { case [final b, final #]: use(k); } }',
        'f() { switch (a) { case {"k": final #}: use(k); } }',
        'f() => switch (a) { [final #] => use(k), _ => 1 };',
        'f() => switch (a) { {"k": final #} => use(k), _ => 1 };',
        'f() { switch (a) { case final #: use(k); } }',
        'f() { switch (a) { case B(:final #): return use(k); } }',
        'f() => switch (a) { final # => use(k) };',
        'f() => switch (a) { B(:final #) => use(k), _ => 1 };',
      ]);
    });

    test('a condition on the name does not hide it', () {
      expect(behind('${top}f() { if (k.isEmpty) return; use(k); }'),
          'lib/a.dart:1 k');
      expect(
          behind('${top}f() { if (k != g()) { use(k); } }'), 'lib/a.dart:1 k');
      expect(
          behind('${top}f() { while (h(k)) { use(k); } }'), 'lib/a.dart:1 k');
    });

    test('a local variable without a value hides it', () {
      hides([
        'f() { String #; use(k); }',
        'f() { String? #; use(k); }',
        'f() { B<String> #; use(k); }',
        'f() { late final String a, #; use(k); }',
        'f() { late final String a, #, b; use(k); }',
      ]);
    });

    test('a use of the name does not hide it', () {
      for (final code in [
        for (final word in [
          'return', 'await', 'yield', 'throw', 'in', 'case', 'when', 'else', //
          'do',
        ])
          'f() { $word k; use(k); }',
        'f() { g((k) => 1, use(k)); }',
        'f() { void h(String k) {} use(k); }',
        'f() { g((String k) => 1); use(k); }',
        'g(String k) => h(k); f() => use(k);',
        'class A { g(String k) {} final v = use(k); }',
        'f(a) { return a ? g(k) : use(k); }',
        'f() { for (var i = a.k; i < 2; i++) use(k); }',
        'f() { b..k = 2; b?.k = 2; use(k); }',
        'f() { for (final a in g(k)) use(k); }',
        'f() { for (var i = 0; i < k.length; i++) { use(k); } }',
        'f() { map[k] = 1; use(k); }',
        'f() { g(1)[k] = 1; m[0][k] = 2; use(k); }',
        'f() { g(k); h((k) => 1); final a = [k]; use(k); }',
        'f() { g(k: 1); b.k = 2; use(k); }',
        'f() { switch (k) { case 1: use(k); } }',
        'f() { try { g(k); } catch (e) { use(k); } }',
        'f(a) => {k: use(k)};',
        'f(a) => {a: 1, k: use(k)};',
        'f(a) => a ? k : use(k);',
        'f(a) { while (a > k) { use(k); } }',
      ]) {
        expect(behind('$top$code'), 'lib/a.dart:1 k', reason: code);
      }
    });

    test('a value read at run time, or built', () {
      for (final value in [
        'g()', 'await g()', "dotenv.env['K']!", "a ? 'x' : 'y'", "'x' + g()", //
        "'x\${g()}'", "'x' '\$g'", "String.fromEnvironment('K')", "'x'.trim()",
        "['x']", "''", 'null', '42',
      ]) {
        expect(behind('final k = $value;\nf() => use(k);'), isNull,
            reason: value);
      }
    });

    test('a field without a value, or set again', () {
      for (final body in [
        'final String k; f() => use(k);',
        'late final String k; f() => use(k);',
        'final String a, k, b; f() => use(k);',
        "String k = 'x'; g() { k = h(); } f() => use(k);",
        "String k = 'x'; g() { this.k = h(); } f() => use(k);",
        "String k = 'x'; g() { k ??= h(); } f() => use(k);",
        "String k = 'x'; A({this.k}); f() => use(k);",
        "String k = 'x'; A(this.k, {this.b}); f() => use(k);",
        "A() : k = g(); final String k; f() => use(k);",
        'String get k { return g(); } f() => use(k);',
        'String get k => g(); f() => use(k);',
        "String get k => 'x'; set k(String v) {} f() => use(k);",
        "set k(String v) {} String get k => 'x'; f() => use(k);",
        'String k() => g(); f() => use(k);',
      ]) {
        expect(behind('${top}class A { $body }'), isNull, reason: body);
      }
      expect(
          behind("class A {\n  var k = 'x';\n  g() { return this.k; }\n"
              '  f() => use(k);\n}'),
          'lib/a.dart:2 k');
      // `final` can't be set again: that is another `k`.
      expect(
          behind("class A {\n  final k = 'x';\n  g() { b.k = h(); }\n"
              '  f() => use(k);\n}'),
          'lib/a.dart:2 k');
      expect(
          behind("class A {\n  var k = 'x';\n  g() { final k = h(); }\n"
              '  f() => use(k);\n}'),
          'lib/a.dart:2 k');
    });

    test('a file that stops after `=`', () {
      expect(behind('f() => use(k);\nfinal k ='), isNull);
      expect(behind("f() => use(k);\nfinal k = 'x'"), 'lib/a.dart:2 k');
    });

    test('an expression, or an object that is not a type', () {
      for (final use in [
        'k + k', 'k.trim()', 'k!', "'\$k'", 'g(k)', 'config.k', 'widget.k', //
        'this.k', 'A.k', 'a.b.c.k', 'k[0]',
      ]) {
        expect(behind('${top}f() { use($use); }'), isNull, reason: use);
      }
    });
  });

  test('any code at all: an answer, no crash', () {
    const words = [
      'k', 'k', 'k', 'use(k)', 'use(A.k)', 'use(c.k)', 'use(this.k)', //
      "'x'", '=', '=', ',', ';', ';', '(', ')', '[', ']', '{', '}', '=>', ':',
      '.', '<', '>', '?', 'final', 'var', 'const', 'String', 'class A {', 'get',
      'for (', 'if (', 'switch (', 'catch (', 'case', 'in', 'async', 'return',
      "import 'b.dart' as c;", "import 'b.dart' show a,", "part 'b.dart';",
      "part of 'b.dart';", "const k = 'x';", "var k = 'x', b = 1;",
      "class A { static const k = 'x'; f() => use(k); }", 'f() { use(k); }',
      'f(String k) {', 'for (final (a, k) in b) {', 'k = b;', '(a, k) = b;',
    ];
    final random = Random(11);
    String code() => [
          for (var i = random.nextInt(60); i >= 0; i--)
            words[random.nextInt(words.length)]
        ].join(' ');
    var found = 0;
    for (var n = 0; n < 4000; n++) {
      final a = '${code()} use(k)', b = code();
      final files = [DartFile('lib/a.dart', a), DartFile('lib/b.dart', b)];
      final constants = DartConstants(files, package: 'app');
      for (final f in files) {
        for (final call in f.calls({'use'})) {
          for (final arg in f.args(call.open)) {
            final literal = constants.literal(f, arg.start, arg.end);
            if (literal == null) continue;
            found++;
            expect(literal.file.tokens[literal.index].isString, isTrue);
          }
        }
      }
    }
    expect(found, greaterThan(20));
  });

  group('in other files', () {
    const consts = {'lib/consts.dart': "// Keys\nconst k = 'x';\n"};

    test('an imported top-level constant', () {
      for (final uri in ['consts.dart', 'package:app/consts.dart']) {
        expect(behind("import '$uri';\nf() => use(k);", consts),
            'lib/consts.dart:2 k');
        expect(behind("import '$uri' as c;\nf() => use(c.k);", consts),
            'lib/consts.dart:2 k');
      }
      expect(behind('f() => use(k);', consts), isNull);
      expect(behind("import 'other.dart';\nf() => use(k);", consts), isNull);
    });

    test('show names it, a parameter called like the prefix hides it', () {
      expect(behind("import 'consts.dart' show a, k;\nf() => use(k);", consts),
          'lib/consts.dart:2 k');
      expect(behind("import 'consts.dart' as c;\nf(c) => use(c.k);", consts),
          isNull);
    });

    test('through exports, conditional imports and folders', () {
      expect(
          behind("import 'src/all.dart';\nf() => use(k);", {
            'lib/src/all.dart': "export 'one.dart';\nexport '../deep/x.dart';",
            'lib/deep/x.dart': "const k = 'x';",
          }),
          'lib/deep/x.dart:1 k');
      expect(
          behind(
              "import 'stub.dart' if (dart.library.io) 'consts.dart';\n"
              'f() => use(k);',
              consts),
          'lib/consts.dart:2 k');
      // An import of an import is not visible.
      expect(
          behind("import 'mid.dart';\nf() => use(k);",
              {'lib/mid.dart': "import 'consts.dart';", ...consts}),
          isNull);
    });

    test('a static constant of a class', () {
      const keys = {
        'lib/keys.dart': "abstract final class Keys {\n"
            "  static const k = 'x';\n  static String late = g();\n}\n"
            "class Other {\n  static const k = 'y';\n}\n",
      };
      expect(behind("import 'keys.dart';\nf() => use(Keys.k);", keys),
          'lib/keys.dart:2 k');
      expect(behind("import 'keys.dart' as p;\nf() => use(p.Keys.k);", keys),
          'lib/keys.dart:2 k');
      expect(
          behind("import 'keys.dart';\nf() => use(Keys.late);", keys), isNull);
      expect(
          behind("import 'keys.dart';\nf() => use(Keys.none);", keys), isNull);
      expect(behind('f() => use(Keys.k);', keys), isNull);
    });

    test('a static constant of anything that has members', () {
      for (final kind in [
        'class', 'abstract final class', 'mixin', 'mixin class', 'enum', //
        'extension',
      ]) {
        expect(
            behind("$kind A {\n  static const k = 'x';\n}\nf() => use(A.k);"),
            'lib/a.dart:2 k',
            reason: kind);
      }
      expect(
          behind('class A = B with C;\n'
              "class D {\n  static const k = 'x';\n}\nf() => use(A.k);"),
          isNull);
    });

    test('what the library of a part imports', () {
      expect(
          behind("part of 'lib.dart';\nf() => use(k);", {
            'lib/lib.dart': "import 'consts.dart';\npart 'a.dart';",
            ...consts,
          }),
          'lib/consts.dart:2 k');
      expect(
          behind("part of 'lib.dart';\nf() => use(c.k);", {
            'lib/lib.dart': "import 'consts.dart' as c;\npart 'a.dart';",
            ...consts,
          }),
          'lib/consts.dart:2 k');
    });

    test('a part of an imported library', () {
      expect(
          behind("import 'keys.dart';\nf() => use(Keys.k);", {
            'lib/keys.dart': "part 'src/keys.dart';",
            'lib/src/keys.dart': "part of '../keys.dart';\n"
                "class Keys {\n  static const k = 'x';\n}\n",
          }),
          'lib/src/keys.dart:3 k');
    });

    test('a generated part, as envied writes it', () {
      expect(
          behind("import 'env.dart';\nf() => use(Env.key);", {
            'lib/env.dart': "part 'env.g.dart';\n"
                'abstract class Env {\n  static const String key = _Env.key;\n}\n',
            'lib/env.g.dart': "part of 'env.dart';\n"
                "class _Env {\n  static const String key = 'x';\n}\n",
          }),
          'lib/env.g.dart:3 key');
    });

    test('private names stay in their library', () {
      const other = {'lib/b.dart': "const _k = 'x';\nconst k2 = _k;"};
      expect(
          behind(
              "import 'b.dart';\nclass _E {\n  static const k = 'x';\n}\n"
              'f() => use(_E.k);',
              {'lib/b.dart': "class _E {\n  static const k = 'y';\n}\n"}),
          'lib/a.dart:3 k');
      expect(behind("import 'b.dart';\nf() => use(_k);", other), isNull);
      expect(behind("import 'b.dart';\nf() => use(k2);", other),
          'lib/b.dart:1 _k');
      expect(
          behind("part 'b.dart';\nf() => use(_k);", other), 'lib/b.dart:1 _k');
      for (final library in ["'lib.dart'", 'my.lib']) {
        expect(
            behind('part of $library;\nf() => use(_k);',
                {'lib/lib.dart': "part 'a.dart';\nconst _k = 'x';"}),
            'lib/lib.dart:2 _k');
        // From one part to another.
        expect(
            behind('part of $library;\nf() => use(_k);', {
              'lib/lib.dart': "part 'a.dart';\npart 'b.dart';",
              'lib/b.dart': "part of $library;\nconst _k = 'x';",
            }),
            'lib/b.dart:2 _k');
      }
    });

    test('two declarations: which one is used is not known', () {
      expect(
          behind("import 'consts.dart';\nimport 'b.dart';\nf() => use(k);",
              {...consts, 'lib/b.dart': "const k = 'y';"}),
          isNull);
      // The one in this file hides both.
      expect(
          behind(
              "import 'consts.dart';\nimport 'b.dart';\n"
              "const k = 'z';\nf() => use(k);",
              {...consts, 'lib/b.dart': "const k = 'y';"}),
          'lib/a.dart:3 k');
    });

    test('a first-party package', () {
      expect(
          behind("import 'package:core/core.dart';\nf() => use(k);", {
            'package:core/core.dart': "export 'src/keys.dart';",
            'package:core/src/keys.dart': "const k = 'x';",
          }),
          'package:core/src/keys.dart:1 k');
    });
  });
}
