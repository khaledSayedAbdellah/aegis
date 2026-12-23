/// Rules that analyze Dart source code.
library;

import '../l10n/messages.g.dart';

import 'dart:convert';

import '../dart_flow.dart';
import '../dart_scanner.dart';
import '../model.dart';
import '../security/native_analysis.dart' show withoutComments;
import '../project.dart';
import '../util.dart';
import 'dart_constants.dart';
import 'debug_guard.dart';
import 'rule.dart';

const _all = {MasProfile.l1, MasProfile.l2, MasProfile.r};

/// Words that name a secret or a sensitive value.
const _secretWords =
    r'secret|token|api_?key|apikey|passw(?:or)?d|passwd|private_?key|'
    r'client_?secret|access_?key|credential|auth_?token|auth_?key|auth_?code|'
    r'auth_?header|authorization|bearer|session|pin_?code|\bpin\b|'
    r'card_?number|creditcard|national_?id';

/// More of them, short enough to turn up inside other words: `otp` in
/// `rootPath`, `ssn` in `businessNumber`, `iban` in `miniBanner`.
const _shortSecretWords = ['otp', 'ssn', 'iban', 'cvv', 'pwd', 'jwt'];

/// Names that usually hold secrets or sensitive values. A quick look: a
/// short word counts anywhere here, see [_hasSecretWord].
final sensitiveName = RegExp('(?:$_secretWords|${_shortSecretWords.join('|')})',
    caseSensitive: false);

final _secretWord = RegExp(_secretWords, caseSensitive: false);

/// [_shortSecretWords] where they are words.
final _shortSecretWord = RegExp([
  for (final w in _shortSecretWords) _asWord(w),
  '(?<![A-Za-z])iBan(?![a-z])|(?<![A-Z])IBan(?![a-z])',
].join('|'));

/// Matches [w] written in one case, with nothing glued to one of its sides:
/// `userOtp`, `otpcode` and `totp`, not `rootPath` or `footprint`.
String _asWord(String w) {
  final upper = w.toUpperCase();
  return [
    '(?<![A-Za-z])$w', // otp, otpCode, user_otp
    '$w(?![a-z])', // userotp, totpCode
    '${upper[0]}${w.substring(1)}', // Otp, userOtp
    '(?<![A-Z])$upper', // OTP, userOTPCode
    '$upper(?![A-Za-z])', // TOTP, SMSOTP
    '$upper(?=[A-Z][a-z]|s(?![a-z]))', // SMSOTPCode, TOTPs
    '$w(?=code|number|value)|$upper(?=CODE|NUMBER|VALUE)', // userotpcode
    // JSON converters turn the key `OTP` into `oTP`.
    '(?<![A-Za-z])${w[0]}${upper.substring(1)}(?![a-z])',
  ].join('|');
}

/// Words and phrases with a secret word in them that mean something else: the
/// token that cancels a request, a text tokenizer, a login without a password.
final _otherMeaning = RegExp(r'[Cc]ancel(?:l?ation|l?able|l?ed)?_?[Tt]okens?|'
    r'CANCEL(?:L?ATION)?_?TOKENS?|'
    r'[Tt]okeni[sz](?:es?|ers?|ing)(?![a-z])|'
    r'(?:[Pp]assword|[Tt]oken)less|'
    r'[Ss]ecretar(?:y|ies|ial|iat)|'
    r'(?:[Pp]os|[Oo]b)session');

/// How many tokens or sessions, not the tokens themselves: `maxTokens` and
/// `tokensUsed` of a language model, `sessions_opened`. Matched on the words
/// of a name joined by `_`, so `adminTokens` is not a `min`.
final _tokenCount = RegExp(
    r'(?:^|_)(?:max|min|num|number_of|total|used|remaining|input|output|prompt|'
    r'completion|cached|reasoning)(?:_new|_input|_output|_prompt|_completion)*'
    r'_(?:tokens|sessions)$|'
    r'(?:^|_)max_token$|'
    r'(?:^|_)(?:tokens|sessions)_'
    r'(?:used|left|remaining|total|opened|started|completed|per_\w+)$');

/// Suffixes of names that mention a sensitive word but hold something else
/// (`tokenUrl`, `passwordHint`, `authService`, `tokenExpiry`...).
final _notSecretSuffix = RegExp(
    r'(url|uri|endpoint|path|route|label|hint|text|title|message|msg|error|type|field|param|placeholder|prefix|regex|pattern|format|name|service|repository|repo|provider|bloc|cubit|controller|manager|state|status|event|mode|enabled|required|button|screen|page|widget|dialog|view|model|response|request|result|callback|handler|listener|interceptor|client|api|expiry|expires|expiration|expiresat|timestamp|time|date|count|length|validator|visible|visibility|focus|node|icon|color|style|hash|hashes|digest|sha1|sha256|sha512|checksum|fingerprint'
    // Settings and numbers: `session_language`, `otpTimeout`, `tokenLimit`.
    r'|typeid|language|lang|locale|duration|timeout|interval|ttl|seconds|minutes|hours|days|attempts|retries|counts|counter|index|offset|position|limit|quota|budget|usage)$');

/// Stems that make a trailing `key` a real secret (`apiKey`, `secretKey`),
/// as opposed to a storage key name (`tokenKey`, `passwordKey`).
final _secretKeyStem = RegExp(
    r'(api|secret|private|access|encryption|signing|client|aes|hmac|master|license|app|sdk|server|public)$');

/// Whether a word of [name] names a secret.
bool _hasSecretWord(String name) {
  if (!sensitiveName.hasMatch(name)) return false;
  final words = name.replaceAll(_otherMeaning, ' ');
  return _secretWord.hasMatch(words) || _shortSecretWord.hasMatch(words);
}

/// Whether an identifier or map key name likely holds a secret value.
bool isSecretName(String rawName) {
  if (!_hasSecretWord(rawName)) return false;
  final name = rawName.split('.').last;
  if (RegExp(r'^_?(is|has|should|can|did|will|show|on)[A-Z_]').hasMatch(name)) {
    return false;
  }
  final lower = name.toLowerCase().replaceAll(RegExp(r'[_\-]'), '');
  if (_notSecretSuffix.hasMatch(lower)) return false;
  if (lower.endsWith('key') && lower.length > 3) {
    final stem = lower.substring(0, lower.length - 3);
    return _secretKeyStem.hasMatch(stem);
  }
  return _hasSecretWord(name) &&
      !_tokenCount.hasMatch(_words(name).join('_').replaceAll('-', '_'));
}

bool _looksLikePlaceholder(String v) {
  final l = v.toLowerCase();
  return l.contains('your') ||
      l.contains('xxx') ||
      l.contains('example') ||
      l.contains('todo') ||
      l.contains('changeme') ||
      l.contains('replace') ||
      l.contains('placeholder') ||
      l.contains('<') ||
      l.contains('test') ||
      l.contains('dummy') ||
      l.contains('sample') ||
      RegExp(r'^(.)\1+$').hasMatch(v) ||
      RegExp(r'^[*•.\-_ ]+$').hasMatch(v);
}

bool _isWordLike(String v) =>
    RegExp(r'^[A-Za-z]+([_\-. ][A-Za-z]+)*$').hasMatch(v) ||
    RegExp(r'^[a-z][a-zA-Z0-9]*$').hasMatch(v) && !RegExp(r'\d').hasMatch(v);

/// A value that names something rather than hides it: the constant's own
/// name (`otpCode = 'otpCode'`) or a translation key path in capitals
/// (`'AUTH.OTP.ERROR.CODE_4_DIGITS_REQUIRED'`). Both are common in string
/// tables, where a name like `invalidOtp...` would otherwise read as a
/// secret.
bool namesItself(String v, String name) {
  String norm(String s) => s.toLowerCase().replaceAll(RegExp(r'[_\-.]'), '');
  if (norm(v) == norm(name.split('.').last)) return true;
  return RegExp(r'^[A-Z][A-Z0-9_]*(\.[A-Z][A-Z0-9_]*)+$').hasMatch(v);
}

class SecretPattern {
  const SecretPattern(this.name, this.re, this.severity);
  final String name;
  final String re;

  /// [re], compiled once.
  RegExp get regExp => _compiled[re] ??= RegExp(re);
  static final _compiled = <String, RegExp>{};
  final Severity severity;
}

final _base64Body = RegExp(r'^[\s\\n]*[A-Za-z0-9+/]{40,}');

/// Whether a PEM private-key header at [headerEnd] in [text] is followed by
/// key data. A header on its own is just a constant inside a PEM parser
/// (pointycastle, basic_utils...), not a leaked key.
bool pemBodyFollows(String text, int headerEnd, {String? next}) {
  if (_base64Body.hasMatch(text.substring(headerEnd))) return true;
  return next != null && _base64Body.hasMatch(next);
}

/// Secret formats that are recognizable on their own.
const knownSecretPatterns = [
  SecretPattern(
      'AWS access key', r'\b(AKIA|ASIA)[0-9A-Z]{16}\b', Severity.critical),
  SecretPattern('Stripe live secret key', r'\b(sk|rk)_live_[0-9a-zA-Z]{20,}',
      Severity.critical),
  SecretPattern(
      'GitHub token',
      r'\b(ghp|gho|ghs|ghu)_[A-Za-z0-9]{36}\b|github_pat_[A-Za-z0-9_]{50,}',
      Severity.critical),
  SecretPattern(
      'Slack token', r'\bxox[baprs]-[A-Za-z0-9-]{10,}', Severity.critical),
  SecretPattern(
      'Anthropic API key', r'\bsk-ant-[A-Za-z0-9_\-]{20,}', Severity.critical),
  SecretPattern(
      'OpenAI API key', r'\bsk-(proj-)?[A-Za-z0-9_\-]{32,}', Severity.critical),
  SecretPattern('SendGrid API key',
      r'\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{30,}', Severity.critical),
  SecretPattern('Firebase Cloud Messaging server key',
      r'\bAAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{100,}', Severity.critical),
  SecretPattern('Mapbox secret token', r'\bsk\.eyJ[A-Za-z0-9_\-]{20,}',
      Severity.critical),
  SecretPattern('Private key', r'-----BEGIN ([A-Z]+ )?PRIVATE KEY-----',
      Severity.critical),
  SecretPattern(
      'Google API key', r'\bAIza[0-9A-Za-z_\-]{35}\b', Severity.medium),
];

/// [text] with every key in a known format and every value of [secrets]
/// redacted. When [text] is a shortened snippet (`...` at the end) and the
/// cut falls inside one of [secrets], that part is redacted too.
String hideSecrets(String text, Iterable<String> secrets) {
  var out = text;
  for (final pattern in knownSecretPatterns) {
    // Only the header line matches; it gives nothing away.
    if (pattern.name == 'Private key') continue;
    out = out.replaceAllMapped(pattern.regExp, (m) => redact(m[0]!));
  }
  // Longest first, so a value that holds another is hidden whole.
  final values = {
    for (final s in secrets)
      if (s.trim().length >= 4) s
  }.toList()
    ..sort((a, b) => b.length.compareTo(a.length));
  for (final s in values) {
    out = out.replaceAll(s, redact(s));
  }
  if (out.endsWith('...')) {
    final body = out.substring(0, out.length - 3);
    for (final s in values) {
      for (var k = s.length - 1; k >= 4; k--) {
        if (body.endsWith(s.substring(0, k))) {
          return '${body.substring(0, body.length - k)}${redact(s)}...';
        }
      }
    }
  }
  return out;
}

class HardcodedSecretRule extends Rule {
  const HardcodedSecretRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-D01',
        title: Bilingual(En.dartRulesHardcodedSecretInDartCode,
            Ar.dartRulesHardcodedSecretInDartCode),
        description: Bilingual(
            En.dartRulesStringsAreStoredInPlainTextInsideLibappSo,
            Ar.dartRulesStringsAreStoredInPlainTextInsideLibappSo),
        fix: Bilingual(En.dartRulesMoveSecretsToYourBackendKeysThatMust,
            Ar.dartRulesMoveSecretsToYourBackendKeysThatMust),
        severity: Severity.high,
        masvs: ['MASVS-STORAGE-1'],
        maswe: ['MASWE-0004'],
        cwe: 'CWE-798',
        profiles: _all,
      );

  @override
  RuleCheck check(Project project, ProfileSet profile) => RuleCheck([
        // Generated files too: `envied` and similar write secrets into them.
        for (final f in [...project.dartFiles, ...project.generatedDartFiles])
          for (final i in f.stringIndexes())
            if (secretAt(f, i) case final finding?) finding
      ]);

  /// The finding for the string literal at token [i] of [f], if it is one.
  Finding? secretAt(DartFile f, int i) {
    if (f.isDirectiveString(i)) return null;
    final v = f.tokens[i].value ?? '';
    if (v.length < 8) return null;

    for (final pat in knownSecretPatterns) {
      final m = pat.regExp.firstMatch(v);
      if (m == null) continue;
      if (pat.name == 'Google API key' &&
          f.path.endsWith('firebase_options.dart')) {
        return null;
      }
      if (pat.name == 'Private key') {
        final next = f.at(i + 1);
        if (!pemBodyFollows(v, m.end,
            next: next != null && next.isString ? next.value : null)) {
          return null;
        }
      }
      return at(f, i, En.dartRulesFound(value1: pat.name),
          messageAr: Ar.dartRulesFound(value1: pat.name),
          snippet: redact(m.group(0)!),
          severity: pat.severity,
          secret: m.group(0));
    }

    final jwt = jwtRole(v);
    if (jwt != null) {
      return at(
          f,
          i,
          jwt == 'service_role'
              ? 'Supabase service_role JWT found. It bypasses Row Level Security.'
              : 'Hardcoded JWT found.',
          messageAr: jwt == 'service_role'
              ? 'لقيت JWT من نوع service_role بتاع Supabase، وده بيتخطى Row Level Security.'
              : 'لقيت JWT مكتوب في الكود.',
          snippet: redact(v),
          secret: v);
    }

    final name = f.contextName(i);
    if (name == null || !isSecretName(name)) return null;
    if (f.tokens[i].interpolated) return null;
    if (v.contains(' ') || (v.contains('/') && !v.contains('+'))) return null;
    if (_looksLikePlaceholder(v) || _isWordLike(v)) return null;
    if (namesItself(v, name)) return null;
    if (shannonEntropy(v) < 3.0) return null;
    return at(f, i, En.dartRulesPossibleSecretAssignedTo(name: name),
        messageAr: Ar.dartRulesPossibleSecretAssignedTo(name: name),
        snippet: '$name = ${redact(v)}',
        secret: v);
  }
}

/// Returns the `role` claim of a JWT, `''` when it is a JWT without a
/// role, or null when [v] is not a JWT.
String? jwtRole(String v) {
  final m = RegExp(
          r'\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}')
      .firstMatch(v);
  if (m == null) return null;
  try {
    var payload = m.group(0)!.split('.')[1];
    payload = payload.padRight((payload.length + 3) ~/ 4 * 4, '=');
    final json = jsonDecode(utf8.decode(base64Url.decode(payload)));
    if (json is Map && json['role'] != null) return json['role'].toString();
  } catch (_) {
    // Not decodable: still a JWT-shaped string.
  }
  return '';
}

/// Hosts whose `http://` URLs are local, documentation or XML namespaces.
/// The host must end there (`:port`, a path, `?`, `#` or the end), so
/// `http://localhost.acme-prod.com` or `http://10.0.2.25` don't pass.
final _safeHttpHosts = RegExp(
    r'^http://(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|10\.0\.2\.2|\[::1\]|'
    r'example\.(?:com|org|net)|'
    r'schemas\.(?:android\.com|microsoft\.com|xmlsoap\.org|openxmlformats\.org|google\.com)|'
    r'www\.w3\.org|xmlns\.com|ns\.adobe\.com|www\.apache\.org|purl\.org|json-schema\.org)'
    r'(?=[:/?#]|$)');

class CleartextUrlRule extends Rule {
  const CleartextUrlRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-D02',
        title: Bilingual(En.dartRulesCleartextHttpUrlInCode,
            Ar.dartRulesCleartextHttpUrlInCode),
        description: Bilingual(En.dartRulesRequestsToHttpUrlsCanBeReadAnd,
            Ar.dartRulesRequestsToHttpUrlsCanBeReadAnd),
        fix: Bilingual(En.dartRulesUseHttpsForEveryEndpoint,
            Ar.dartRulesUseHttpsForEveryEndpoint),
        severity: Severity.medium,
        l2Severity: Severity.high,
        masvs: ['MASVS-NETWORK-1'],
        maswe: ['MASWE-0026'],
        cwe: 'CWE-319',
        profiles: _all,
      );

  static final _cleartextScheme = RegExp(r'^(?:http|ws|ftp|mqtt)://');

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    final out = <Finding>[];
    for (final f in project.dartFiles) {
      for (final i in f.stringIndexes()) {
        final v = f.tokens[i].value ?? '';
        final scheme = _cleartextScheme.firstMatch(v);
        if (scheme == null) continue;
        // A bare scheme ('http://') is a prefix check, not a URL.
        if (v.length == scheme.end) continue;
        if (_safeHttpHosts.hasMatch(v.replaceRange(0, scheme.end, 'http://'))) {
          continue;
        }
        out.add(at(f, i, En.dartRulesCleartextUrl(value1: shorten(v, 80)),
            messageAr: Ar.dartRulesCleartextUrl(value1: shorten(v, 80))));
      }
      // gRPC without TLS.
      for (final c in f.calls({'insecure'})) {
        if (c.receiver != 'ChannelCredentials' ||
            _guardedByDebug(f, c.nameIndex)) {
          continue;
        }
        out.add(at(
            f,
            c.nameIndex,
            En.cleartextChannel(
                channel: 'gRPC', code: 'ChannelCredentials.insecure()'),
            messageAr: Ar.cleartextChannel(
                channel: 'gRPC', code: 'ChannelCredentials.insecure()')));
      }
      // MQTT: mqtt_client connects without TLS unless `secure = true`.
      final mqtt = f.calls({'MqttServerClient', 'withPort'}).where((c) =>
          c.name == 'MqttServerClient' || c.receiver == 'MqttServerClient');
      if (mqtt.isNotEmpty &&
          !RegExp(r'\.secure\s*=\s*true').hasMatch(f.source) &&
          !f.source.contains('wss://')) {
        final c = mqtt.first;
        if (!_guardedByDebug(f, c.nameIndex)) {
          out.add(at(
              f,
              c.nameIndex,
              En.cleartextChannel(
                  channel: 'MQTT',
                  code: 'MqttServerClient without secure = true'),
              messageAr: Ar.cleartextChannel(
                  channel: 'MQTT',
                  code: 'MqttServerClient من غير secure = true')));
        }
      }
    }
    return RuleCheck(out);
  }
}

class TlsBypassRule extends Rule {
  const TlsBypassRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-D03',
        title: Bilingual(En.dartRulesTlsCertificateValidationDisabled,
            Ar.dartRulesTlsCertificateValidationDisabled),
        description: Bilingual(
            En.dartRulesACertificateCallbackThatAlwaysReturnsTrueAccepts,
            Ar.dartRulesACertificateCallbackThatAlwaysReturnsTrueAccepts),
        fix: Bilingual(En.dartRulesRemoveTheCallbackForSelfSignedDevServersUse,
            Ar.dartRulesRemoveTheCallbackForSelfSignedDevServersUse),
        severity: Severity.critical,
        masvs: ['MASVS-NETWORK-1'],
        maswe: ['MASWE-0027'],
        cwe: 'CWE-295',
        profiles: _all,
      );

  static const _names = {
    'badCertificateCallback',
    'onBadCertificate',
    'validateCertificate'
  };

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    final out = <Finding>[];
    for (final f in project.dartFiles) {
      for (var i = 0; i + 2 < f.tokens.length; i++) {
        final t = f.tokens[i];
        if (!t.isIdent || !_names.contains(t.text)) continue;
        final op = f.tokens[i + 1];
        if (!(op.isPunct('=') || op.isPunct(':'))) continue;
        // A closure, or a variable / function holding one.
        final value = f.at(i + 2);
        final end = f.at(i + 3);
        final named = value != null &&
            value.isIdent &&
            end != null &&
            (end.isPunct(';') || end.isPunct(',') || end.isPunct(')')) &&
            callbackAlwaysTrue(f, value.text, i + 2);
        if (alwaysReturnsTrue(f, i + 2) || named) {
          if (_guardedByDebug(f, i)) continue;
          out.add(at(f, i, En.dartRulesAcceptsEveryCertificate(value1: t.text),
              messageAr: Ar.dartRulesAcceptsEveryCertificate(value1: t.text)));
        }
      }
    }
    return RuleCheck(out);
  }
}

/// Whether the closure starting at token [start] always returns `true`.
bool alwaysReturnsTrue(DartFile f, int start) {
  final open = f.at(start);
  if (open == null || !open.isPunct('(')) return false;
  final close = f.matchOf(start);
  if (close == null) return false;
  // Parenthesized closure: `= ((cert, host, port) => true)`.
  final inner = f.at(start + 1);
  if (inner != null && inner.isPunct('(')) {
    final innerClose = f.matchOf(start + 1);
    final after = innerClose == null ? null : f.at(innerClose + 1);
    if (after != null && (after.isPunct('=>') || after.isPunct('{'))) {
      return alwaysReturnsTrue(f, start + 1);
    }
  }
  final next = f.at(close + 1);
  if (next == null) return false;
  if (next.isPunct('=>')) {
    final v = f.at(close + 2);
    final after = f.at(close + 3);
    return v != null &&
        v.isIdent &&
        v.text == 'true' &&
        (after == null ||
            after.isPunct(';') ||
            after.isPunct(',') ||
            after.isPunct(')'));
  }
  if (next.isPunct('{')) {
    final end = f.matchOf(close + 1);
    if (end == null) return false;
    return _blockAlwaysTrue(f, close + 1, end);
  }
  return false;
}

/// Words in identifiers that show the callback looks at the certificate or
/// the host: `cert.sha256`, `pinnedHashes`, `isTrusted(host)`.
const _checkWords = {
  'sha', 'sha1', 'sha256', 'fingerprint', 'fingerprints', 'pem', 'der', //
  'pin', 'pins', 'pinned', 'pinning', 'hash', 'hashes', 'subject', 'issuer',
  'trusted', 'trust', 'allowed', 'allow', 'expected', 'valid', 'verify',
  'verified', 'compare', 'equals', 'contains', 'matches',
};

/// The words of an identifier: `pinnedCertHashes` -> pinned, cert, hashes.
Iterable<String> _words(String identifier) => identifier
    .replaceAllMapped(RegExp(r'([a-z0-9])([A-Z])'), (m) => '${m[1]} ${m[2]}')
    .split(RegExp(r'[\s_$]+'))
    .where((w) => w.isNotEmpty)
    .map((w) => w.toLowerCase());

/// Whether the block `{ ... }` from [open] to [close] returns only `true`
/// and checks nothing. Read on tokens: words inside strings
/// (`print('cert from provider')`) and comments don't count as checks, and
/// neither does reading the certificate without deciding on it
/// (`debugPrint(c.subject)`): a check is a comparison or a check word inside
/// an `if` / `while` / `for` / `switch` condition, or a return other than
/// `return true;`.
bool _blockAlwaysTrue(DartFile f, int open, int close) {
  final parents = enclosingBrackets(f);
  bool inCondition(int k) {
    for (var b = parents[k]; b > open; b = parents[b]) {
      if (!f.tokens[b].isPunct('(')) continue;
      final kw = f.at(b - 1);
      if (kw != null &&
          kw.isIdent &&
          const {'if', 'while', 'for', 'switch'}.contains(kw.text)) {
        return true;
      }
    }
    return false;
  }

  var returnsTrue = false;
  for (var k = open + 1; k < close; k++) {
    final t = f.tokens[k];
    if (t.isIdent && t.text == 'return') {
      final v = f.at(k + 1);
      final after = f.at(k + 2);
      if (v != null &&
          v.isIdent &&
          v.text == 'true' &&
          after != null &&
          after.isPunct(';')) {
        returnsTrue = true;
      } else {
        return false; // Returns something else somewhere.
      }
      continue;
    }
    final check = t.isPunct('==') ||
        t.isPunct('!=') ||
        (t.isIdent && _words(t.text).any(_checkWords.contains));
    if (check && inCondition(k)) return false;
  }
  return returnsTrue;
}

/// Whether [name], assigned to a certificate callback at token [use], holds
/// a closure or names a function that always returns `true`:
/// `final cb = (c, h, p) => true; client.badCertificateCallback = cb;`.
///
/// The name is resolved like Dart does: the nearest assignment before [use]
/// in a block around it, then class members and top-level variables, then a
/// function of that name. A parameter of an enclosing function is unknown.
bool callbackAlwaysTrue(DartFile f, String name, [int? use]) {
  final parents = enclosingBrackets(f);
  final at = use ?? f.tokens.length;
  bool encloses(int brace) {
    if (brace < 0) return true;
    final end = f.matchOf(brace);
    return end != null && brace < at && at < end;
  }

  // A parameter of a function around the use.
  for (var b = at < parents.length ? parents[at] : -1; b >= 0; b = parents[b]) {
    if (!f.tokens[b].isPunct('{')) continue;
    var p = b - 1;
    var t = f.at(p);
    if (t != null && t.isIdent && (t.text == 'async' || t.text == 'sync')) {
      t = f.at(--p);
    }
    if (t == null || !t.isPunct(')')) continue;
    final paramsOpen = f.matchOf(p);
    if (paramsOpen == null) continue;
    for (var k = paramsOpen + 1; k < p; k++) {
      if (f.tokens[k].isIdent && f.tokens[k].text == name) return false;
    }
  }

  int? local;
  int? member;
  for (var k = 0; k + 2 < f.tokens.length; k++) {
    final t = f.tokens[k];
    if (!t.isIdent || t.text != name) continue;
    if (k > 0 && (f.tokens[k - 1].isPunct('.'))) continue;
    if (!f.tokens[k + 1].isPunct('=')) continue;
    final scope = parents[k];
    if (scope >= 0 && !f.tokens[scope].isPunct('{')) continue;
    if (!encloses(scope)) continue;
    if (scope < 0 || isTypeBody(f, scope)) {
      member ??= k;
    } else if (k < at) {
      local = k; // The last one before the use wins.
    }
  }
  final decl = local ?? member;
  if (decl != null) return alwaysReturnsTrue(f, decl + 2);

  final body = f.functionBody(name);
  if (body == null) return false;
  final start = f.tokens[body.start];
  if (start.isPunct('=>')) {
    final v = f.at(body.start + 1);
    return v != null &&
        v.isIdent &&
        v.text == 'true' &&
        body.end == body.start + 1;
  }
  return _blockAlwaysTrue(f, body.start, body.end);
}

/// Whether the code at token [index] only runs in debug builds (see
/// [guardedByDebugBuild]).
bool _guardedByDebug(DartFile f, int index) => guardedByDebugBuild(f, index);

class InsecureStorageRule extends Rule {
  const InsecureStorageRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-D04',
        title: Bilingual(En.dartRulesSensitiveDataInPlainStorage,
            Ar.dartRulesSensitiveDataInPlainStorage),
        description: Bilingual(
            En.dartRulesSharedpreferencesGetstorageAndPlainHiveBoxesAreUnencrypted,
            Ar.dartRulesSharedpreferencesGetstorageAndPlainHiveBoxesAreUnencrypted),
        fix: Bilingual(
            En.dartRulesStoreTokensPasswordsAndPinsInFlutterSecureStorageKeychain,
            Ar.dartRulesStoreTokensPasswordsAndPinsInFlutterSecureStorageKeychain),
        severity: Severity.medium,
        l2Severity: Severity.high,
        masvs: ['MASVS-STORAGE-1'],
        maswe: ['MASWE-0001'],
        cwe: 'CWE-312',
        profiles: _all,
      );

  // setBool is left out on purpose: a true/false flag such as
  // 'remember_session' is not a secret, whatever its key is called.
  static const _writers = {
    'setString', 'setStringList', 'setInt', 'setDouble', //
    'write', 'put', 'putAll', 'add',
  };

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    final out = <Finding>[];
    final encryptedIsar =
        project.dartFiles.any((f) => f.source.contains('encryptionKey:'));
    final encryptedSql = project.usesPackage('sqflite_sqlcipher') ||
        project.usesPackage('sqlcipher_flutter_libs') ||
        project.usesPackage('encrypted_drift');
    for (final f in project.dartFiles) {
      for (final c in f.calls(_writers)) {
        final recv = c.receivers.join('.').toLowerCase();
        if (recv.isEmpty || recv.contains('secure')) continue;
        final isPlain = recv.contains('pref') ||
            recv.contains('getstorage') ||
            recv.contains('box') ||
            recv.contains('hive') ||
            (c.name.startsWith('set') && recv.contains('storage'));
        if (!isPlain) continue;
        if ((c.name == 'add' || c.name == 'putAll') && !recv.contains('box')) {
          continue;
        }
        final args = f.args(c.open);
        if (args.isEmpty) continue;
        final keyArg = args.first;
        String? keyName;
        final kt = f.tokens[keyArg.start];
        if (keyArg.start == keyArg.end && kt.isString) {
          keyName = kt.value;
        } else if (keyArg.start == keyArg.end && kt.isIdent) {
          keyName = kt.text;
        } else {
          keyName = f.text(keyArg.start, keyArg.end);
        }
        var valueName = '';
        if (args.length > 1) valueName = f.text(args[1].start, args[1].end);
        if (keyName == null) continue;
        final hit = isSecretName(keyName) ||
            (valueName.isNotEmpty && isSecretName(valueName));
        if (!hit) continue;
        out.add(at(f, c.nameIndex,
            'Sensitive value "${shorten(keyName, 40)}" written with ${c.receivers.isEmpty ? '' : '${c.receivers.first}.'}${c.name}().',
            messageAr:
                'قيمة حساسة "${shorten(keyName, 40)}" بتتخزن بـ ${c.name}() من غير تشفير.'));
      }
      // Hive boxes named for secrets, opened without encryption.
      for (final c in f.calls({'openBox', 'openLazyBox'})) {
        if (c.receiver != 'Hive') continue;
        final args = f.args(c.open);
        if (args.isEmpty || f.namedArg(args, 'encryptionCipher') != null) {
          continue;
        }
        final t = f.tokens[args.first.start];
        if (!t.isString || !_secretStore.hasMatch(t.value ?? '')) continue;
        out.add(at(f, c.nameIndex, En.plainHiveBox(box: t.value!),
            messageAr: Ar.plainHiveBox(box: t.value!)));
      }
      // drift tables, Isar collections and ObjectBox entities with secret
      // fields, when the database isn't encrypted.
      for (final m in _entityClass.allMatches(f.source)) {
        final annotation = m[1] ?? '';
        final drift = m[3] != null;
        if (annotation.isEmpty && !drift) continue;
        final store = drift
            ? 'drift'
            : annotation.contains('Entity')
                ? 'ObjectBox'
                : 'Isar';
        if (store == 'drift' && encryptedSql) continue;
        if (store == 'Isar' && encryptedIsar) continue;
        var depth = 1, end = m.end;
        while (end < f.source.length && depth > 0) {
          final ch = f.source[end];
          if (ch == '{') depth++;
          if (ch == '}') depth--;
          end++;
        }
        final body = f.source.substring(m.end, end);
        final fields = drift ? _driftColumn : _entityField;
        for (final field in fields.allMatches(body)) {
          if (!isSecretName(field[1]!)) continue;
          final line = '\n'
                  .allMatches(f.source.substring(0, m.end + field.start))
                  .length +
              1;
          out.add(inFile(
              f.path,
              line,
              En.plainEntityField(
                  store: store, entity: m[2]!, field: field[1]!),
              messageAr: Ar.plainEntityField(
                  store: store, entity: m[2]!, field: field[1]!)));
        }
      }
      // SQLite tables with sensitive columns in an unencrypted database.
      if (!encryptedSql) {
        for (final i in f.stringIndexes()) {
          final sql = f.tokens[i].value ?? '';
          final table = RegExp(
                  r'create\s+table\s+(?:if\s+not\s+exists\s+)?[`"\[]?(\w+)',
                  caseSensitive: false)
              .firstMatch(sql);
          if (table == null) continue;
          final column = _secretColumn.firstMatch(sql.substring(table.end));
          if (column == null) continue;
          out.add(at(
              f, i, En.plainSqlTable(table: table[1]!, column: column[0]!),
              messageAr:
                  Ar.plainSqlTable(table: table[1]!, column: column[0]!)));
        }
      }
    }
    return RuleCheck(out);
  }

  static final _entityClass = RegExp(
      r'(@(?:collection|Collection\(\)|Entity\(\))\s+)?class\s+(\w+)(\s+extends\s+Table)?[^{;]*\{');
  static final _driftColumn =
      RegExp(r'(?:TextColumn|BlobColumn)\s+get\s+(\w+)');
  static final _entityField =
      RegExp(r'(?:String|List<int>|Uint8List|List<String>)\??\s+(\w+)\s*[;=]');

  static final _secretStore = RegExp(
      r'secret|token|auth|credential|password|session|wallet|card|\bpin\b|vault|keys?\b',
      caseSensitive: false);

  static final _secretColumn = RegExp(
      r'\b(?:password|passwd|pass_hash|access_token|refresh_token|auth_token|token|secret|pin|pin_code|card_number|cvv|ssn|private_key|api_key)\b',
      caseSensitive: false);
}

class WeakCryptoRule extends Rule {
  const WeakCryptoRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-D05',
        title: Bilingual(
            En.dartRulesWeakCryptography, Ar.dartRulesWeakCryptography),
        description: Bilingual(En.dartRulesMd5Sha1AreBrokenForSecurityUseAndEcb,
            Ar.dartRulesMd5Sha1AreBrokenForSecurityUseAndEcb),
        fix: Bilingual(En.dartRulesUseSha256OrBetterForHashingArgon2Pbkdf2For,
            Ar.dartRulesUseSha256OrBetterForHashingArgon2Pbkdf2For),
        severity: Severity.medium,
        masvs: ['MASVS-CRYPTO-1'],
        maswe: ['MASWE-0007', 'MASWE-0008'],
        cwe: 'CWE-327',
        profiles: _all,
      );

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    final out = <Finding>[];
    for (final f in project.dartFiles) {
      for (final c in f.calls({'convert'})) {
        final r = c.receiver;
        if (r == 'md5' || r == 'sha1') {
          out.add(at(f, c.nameIndex, En.dartRulesIsUsedForHashing(r: r),
              messageAr: Ar.dartRulesIsUsedForHashing(r: r)));
        }
      }
      for (var i = 0; i + 2 < f.tokens.length; i++) {
        final t = f.tokens[i];
        if (t.isIdent &&
            t.text == 'AESMode' &&
            f.tokens[i + 1].isPunct('.') &&
            f.tokens[i + 2].text == 'ecb') {
          out.add(at(f, i, En.dartRulesAesInEcbMode,
              messageAr: Ar.dartRulesAesInEcbMode));
        }
        if (t.isIdent &&
            (t.text == 'MD5Digest' ||
                t.text == 'SHA1Digest' ||
                t.text == 'DESedeEngine' ||
                t.text == 'DESEngine' ||
                t.text == 'RC4Engine')) {
          out.add(at(f, i, En.dartRulesIsAWeakAlgorithm(value1: t.text),
              messageAr: Ar.dartRulesIsAWeakAlgorithm(value1: t.text)));
        }
        if (t.isString) {
          final v = (t.value ?? '').toUpperCase();
          if (RegExp(r'^(AES/ECB|DES/|DESEDE/|RC4(/|$)|AES/CBC/NOPADDING)')
              .hasMatch(v)) {
            out.add(at(
                f, i, En.dartRulesWeakCipherTransformation(value1: t.value),
                messageAr:
                    Ar.dartRulesWeakCipherTransformation(value1: t.value)));
          }
        }
      }
    }
    return RuleCheck(out);
  }
}

final _cryptoKeyName = RegExp(r'(?:(?:en|de)crypt(?:ion|ed|or)?|cipher|hmac|'
    r'(?:^|_)(?:crypto?|aes(?:_?(?:128|192|256))?|symmetric|signing|master|enc))'
    r'_?key(?:_?(?:base_?64|b64|hex|string|str|value))?$');

/// Whether [name] is a key for encryption or signing: `encryptionKey`,
/// `_aes256Key`, `HMAC_KEY_B64`. Not a public key, and not the names that
/// [isSecretName] knows (`secretKey`, `privateKey`).
bool namesCryptoKey(String name) {
  final words = _words(name.split('.').last).join('_').replaceAll('-', '_');
  return _cryptoKeyName.hasMatch(words) && !words.contains('public');
}

/// Whether [v], the value of [name], can be a key rather than a name for one
/// (`hive_encryption_key_v2`), a text, a path or a public key.
bool looksLikeKeyMaterial(String v, String name) =>
    v.length >= 16 &&
    RegExp(r'^[\x21-\x7E]+$').hasMatch(v) &&
    !v.contains('://') &&
    !_looksLikePlaceholder(v) &&
    !_isIdentifierLike(v) &&
    !namesItself(v, name) &&
    !_isPublicKey(v) &&
    shannonEntropy(v) >= 3.0;

/// Words and small numbers joined by `_`, `-`, `.`, `:`, `/` or `#`, as in
/// storage keys, ids and paths. `{{ENCRYPTION_KEY}}` and `%AES_KEY%` too: a
/// build fills them in.
bool _isIdentifierLike(String v) {
  final core = v.replaceAll(RegExp(r'^\W+|\W+$'), '');
  return _isWordLike(core) ||
      core.split(RegExp(r'[_\-.:/#]+')).every((part) =>
          part.length <= 20 &&
          RegExp(r'^(?:[A-Za-z]{2,}\d{0,4}[A-Za-z]*|[A-Za-z]\d{0,3}|\d{0,4})$')
              .hasMatch(part));
}

/// A public key or certificate in Base64 (DER), `exponent|modulus` in hex, or
/// the fingerprint of a certificate (`AB:CD:...`): none of them is a secret.
bool _isPublicKey(String v) {
  if (RegExp(r'^\d+\|[0-9A-Fa-f]+$|^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){15,}$')
      .hasMatch(v)) {
    return true;
  }
  if (!v.startsWith('M')) return false;
  final List<int> der;
  try {
    der = base64.decode(base64.normalize(v));
  } on FormatException {
    return false;
  }
  if (der.length < 8 || der[0] != 0x30) return false; // Not a DER sequence.
  // Its length: one byte, or `0x80 + n` and then n bytes.
  final more = der[1] < 0x80 ? 0 : der[1] & 0x7F;
  final inside = 2 + more;
  if (inside + 2 > der.length) return false;
  final length = more == 0
      ? der[1]
      : der.sublist(2, inside).fold(0, (n, b) => n * 256 + b);
  if (inside + length != der.length) return false;
  // A private key starts with its version, a number of one byte.
  return !(der[inside] == 0x02 && der[inside + 1] == 1);
}

class StaticKeyRule extends Rule {
  const StaticKeyRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-D06',
        title: Bilingual(En.dartRulesHardcodedEncryptionKeyOrIv,
            Ar.dartRulesHardcodedEncryptionKeyOrIv),
        description: Bilingual(En.dartRulesAKeyOrIvWrittenInTheCode,
            Ar.dartRulesAKeyOrIvWrittenInTheCode),
        fix: Bilingual(
            En.dartRulesGenerateKeysAtRuntimeKeyFromsecurerandomRandomSecureKeep,
            Ar.dartRulesGenerateKeysAtRuntimeKeyFromsecurerandomRandomSecureKeep),
        severity: Severity.high,
        masvs: ['MASVS-CRYPTO-2'],
        maswe: ['MASWE-0013', 'MASWE-0014'],
        cwe: 'CWE-321',
        profiles: _all,
      );

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    final out = <Finding>[];
    final files = [...project.dartFiles, ...project.generatedDartFiles];
    final constants = DartConstants(files, package: project.name);
    // One finding for a constant, however often it is used. A string used as
    // a key and as an IV is reported as a key.
    final keys = <(DartFile, int), String>{}, ivs = <(DartFile, int), String>{};
    for (final f in project.dartFiles) {
      for (final c in f.calls({'fromUtf8', 'fromBase64', 'fromBase16'})) {
        final r = c.receiver;
        if (r != 'Key' && r != 'IV') continue;
        final args = f.args(c.open);
        if (args.isEmpty) continue;
        final a = args.first;
        if (a.start == a.end && f.tokens[a.start].isString) {
          out.add(at(f, c.nameIndex,
              En.dartRulesIsCalledWithALiteral(r: r, value2: c.name),
              messageAr: Ar.dartRulesIsCalledWithALiteral(r: r, value2: c.name),
              snippet: '$r.${c.name}(${redact(f.tokens[a.start].value ?? '')})',
              secret: f.tokens[a.start].value));
        } else if (constants.literal(f, a.start, a.end) case final found?) {
          (r == 'IV' ? ivs : keys)[(found.file, found.index)] = found.name;
        }
      }
      for (final c in f.calls({'IV'})) {
        final args = f.args(c.open);
        if (args.isEmpty) continue;
        final txt =
            f.text(args.first.start, args.first.end).replaceAll(' ', '');
        if (RegExp(r'^Uint8List\(\d+\)$').hasMatch(txt)) {
          out.add(at(f, c.nameIndex, En.dartRulesIvMadeOfZeroBytes(txt: txt),
              messageAr: Ar.dartRulesIvMadeOfZeroBytes(txt: txt)));
        }
      }
    }
    for (final f in files) {
      for (final i in f.stringIndexes()) {
        final key = keys[(f, i)] ?? _namedKey(f, i);
        final name = key ?? ivs[(f, i)];
        if (name == null) continue;
        // AEG-D01 already reports `const secretKey = '...'`.
        if (const HardcodedSecretRule().secretAt(f, i) != null) continue;
        final value = f.tokens[i].value ?? '';
        out.add(at(
            f,
            i,
            key == null
                ? En.nativeStaticIv(name: name)
                : En.dartStaticKey(name: name),
            messageAr: key == null
                ? Ar.nativeStaticIv(name: name)
                : Ar.dartStaticKey(name: name),
            snippet: '$name = ${redact(value)}',
            secret: value));
      }
    }
    out.addAll(_native(project));
    return RuleCheck(out);
  }

  /// The name that the string at token [i] gets, when it is one for a crypto
  /// key and the string can be a key: `encryptionKey = '...'`.
  static String? _namedKey(DartFile f, int i) {
    final name = f.contextName(i);
    return name != null &&
            namesCryptoKey(name) &&
            !f.tokens[i].interpolated &&
            looksLikeKeyMaterial(f.tokens[i].value ?? '', name)
        ? name
        : null;
  }

  /// Kotlin and Java files that build a cipher key or IV.
  static final _usesCrypto =
      RegExp(r'\b(?:SecretKeySpec|IvParameterSpec|GCMParameterSpec)\b');

  /// `String key = "..."`, `val secretKey = "..."` (8+ characters).
  static final _keyLiteral = RegExp(
      r'(?:\bval|\bvar|\bString|\bconst\s+val)\s+(\w*(?:key|Key|KEY|secret|Secret|SECRET)\w*)\s*(?::\s*String\s*)?=\s*"([^"\\$]{8,})"');

  /// `SecretKeySpec("...".toByteArray(), ...)` and `.getBytes()`.
  static final _inlineKey =
      RegExp(r'SecretKeySpec\(\s*"([^"]{4,})"\s*\.\s*(?:toByteArray|getBytes)');

  /// `byte[] iv = {0, 1, ...}`, `val iv = byteArrayOf(...)`,
  /// `IvParameterSpec(ByteArray(16))`, `IvParameterSpec(new byte[16])`.
  static final _ivLiteral = RegExp(
      r'(?:\bbyte\s*\[\]\s*(\w*(?:iv|Iv|IV)\w*)\s*=\s*(?:new\s+byte\s*\[\]\s*)?\{|'
      r'\b(?:val|var)\s+(\w*(?:iv|Iv|IV)\w*)\s*(?::\s*ByteArray\s*)?=\s*byteArrayOf\(\s*(?:0x)?\d|'
      r'IvParameterSpec\(\s*(ByteArray\(\s*\d+\s*\)|new\s+byte\s*\[\s*\d+\s*\])\s*\))');

  List<Finding> _native(Project project) {
    final out = <Finding>[];
    for (final file in [
      ...project.androidNativeSources,
      ...project.sharedNativeSources,
    ]) {
      if (!file.path.endsWith('.kt') && !file.path.endsWith('.java')) continue;
      final code = withoutComments(file.text);
      if (!_usesCrypto.hasMatch(code)) continue;
      int line(int offset) =>
          '\n'.allMatches(code.substring(0, offset)).length + 1;
      for (final m in _keyLiteral.allMatches(code)) {
        // Only a string that becomes key bytes, not a key alias, a
        // preference name or an API key that is itself being encrypted.
        final name = m[1]!;
        final n = RegExp.escape(name);
        if (!RegExp('(?<!(?:doFinal|update|encrypt|decrypt)\\(\\s*)'
                '\\b$n\\s*\\.\\s*(?:toByteArray|getBytes|encodeToByteArray)'
                '\\s*\\(|SecretKeySpec\\([^;\\n]*\\b$n\\b')
            .hasMatch(code)) {
          continue;
        }
        out.add(inFile(file.path, line(m.start), En.nativeStaticKey(name: name),
            messageAr: Ar.nativeStaticKey(name: name),
            snippet: '$name = ${redact(m[2]!)}',
            secret: m[2]));
      }
      for (final m in _inlineKey.allMatches(code)) {
        out.add(inFile(
            file.path, line(m.start), En.nativeStaticKey(name: 'SecretKeySpec'),
            messageAr: Ar.nativeStaticKey(name: 'SecretKeySpec'),
            snippet: 'SecretKeySpec(${redact(m[1]!)}...)',
            secret: m[1]));
      }
      for (final m in _ivLiteral.allMatches(code)) {
        final name = m[1] ?? m[2] ?? m[3]!;
        out.add(inFile(file.path, line(m.start), En.nativeStaticIv(name: name),
            messageAr: Ar.nativeStaticIv(name: name)));
      }
    }
    return out;
  }
}

class InsecureRandomRule extends Rule {
  const InsecureRandomRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-D07',
        title: Bilingual(En.dartRulesPredictableRandomForSecurityValues,
            Ar.dartRulesPredictableRandomForSecurityValues),
        description: Bilingual(
            En.dartRulesRandomIsNotCryptographicallySecureTokensOtpsNonces,
            Ar.dartRulesRandomIsNotCryptographicallySecureTokensOtpsNonces),
        fix: Bilingual(En.dartRulesUseRandomSecureForAnythingSecurityRelated,
            Ar.dartRulesUseRandomSecureForAnythingSecurityRelated),
        severity: Severity.medium,
        masvs: ['MASVS-CRYPTO-1'],
        maswe: ['MASWE-0012'],
        cwe: 'CWE-338',
        profiles: _all,
      );

  static final _securityContext = RegExp(
      r'(token|otp|nonce|salt|\biv\b|key|passw|secret|pin|session|uuid|verifier|challenge)',
      caseSensitive: false);

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    final out = <Finding>[];
    for (final f in project.dartFiles) {
      for (final c in f.calls({'Random'})) {
        if (c.receivers.isNotEmpty && c.receiver != 'math') continue;
        final line = f.lineOfToken(c.nameIndex);
        final window = [
          for (var l = line - 3; l <= line + 3; l++) f.lineText(l)
        ].join(' ');
        if (_securityContext.hasMatch(_withoutKeys(window))) {
          out.add(at(
              f, c.nameIndex, En.dartRulesRandomUsedNearSecuritySensitiveCode,
              messageAr: Ar.dartRulesRandomUsedNearSecuritySensitiveCode));
        }
      }
    }
    // Kotlin and Java: java.util.Random, kotlin.random.Random, Math.random.
    final native = RegExp(
        r'(?<!Secure)\bRandom\s*\(\s*\d*\s*\)|\bMath\.random\s*\(|(?<![\w.])Random\.next\w*\s*\(');
    for (final file in [
      ...project.androidNativeSources,
      ...project.sharedNativeSources,
    ]) {
      if (!file.path.endsWith('.kt') && !file.path.endsWith('.java')) continue;
      final lines = withoutComments(file.text).split('\n');
      for (var i = 0; i < lines.length; i++) {
        final m = native.firstMatch(lines[i]);
        if (m == null) continue;
        final window = lines
            .sublist(i - 3 < 0 ? 0 : i - 3,
                i + 4 > lines.length ? lines.length : i + 4)
            .join(' ');
        if (!_securityContext.hasMatch(_withoutKeys(window))) continue;
        final api = m[0]!.replaceAll(RegExp(r'\s*\(.*'), '()');
        out.add(inFile(file.path, i + 1, En.nativeInsecureRandom(api: api),
            messageAr: Ar.nativeInsecureRandom(api: api)));
      }
    }
    return RuleCheck(out);
  }
}

/// [text] without the `key`s that have nothing to do with crypto: Flutter
/// widget keys (`super.key`, `Key? key`, `ValueKey(...)`, `key: ...`) and
/// map keys (`entry.key`, `.keys`, `key -> value`, `forKey:`).
String _withoutKeys(String text) => text.replaceAll(
    RegExp(
        r'\b(?:super|this|widget|entry|e|it)\.key\b|\bKey\??\s+key\b|'
        r'\b(?:Global|Value|Object|Unique|Local|Page)Key\b|\bKey\s*\(|'
        r'\bkey\s*:|\.keys\b|\bkey\s*->|\bforKey\b|\bkeyboard\w*|\bkeyPath\b',
        caseSensitive: false),
    ' ');

class SensitiveLoggingRule extends Rule {
  const SensitiveLoggingRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-D08',
        title: Bilingual(En.dartRulesSensitiveDataWrittenToLogs,
            Ar.dartRulesSensitiveDataWrittenToLogs),
        description: Bilingual(
            En.dartRulesLogsSurviveInLogcatCrashReportsAndDevice,
            Ar.dartRulesLogsSurviveInLogcatCrashReportsAndDevice),
        fix: Bilingual(En.dartRulesNeverLogSecretsWrapDebugLoggingInIf,
            Ar.dartRulesNeverLogSecretsWrapDebugLoggingInIf),
        severity: Severity.medium,
        masvs: ['MASVS-STORAGE-2'],
        maswe: ['MASWE-0005'],
        cwe: 'CWE-532',
        profiles: _all,
      );

  static const _loggers = {
    'print',
    'debugPrint',
    'log',
    'd',
    'i',
    'w',
    'e',
    'v',
    't',
    'info',
    'debug',
    'warning',
    'severe',
    'fine'
  };
  static final _loggerReceivers = RegExp(
      r'^(_?log(ger)?|developer|talker|_?logService)$',
      caseSensitive: false);

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    final out = <Finding>[];
    for (final f in project.dartFiles) {
      final flow = ValueFlow(f, functions: projectFunctions(project.dartFiles));
      for (final c in f.calls(_loggers)) {
        final r = c.receiver;
        final isBare =
            r == null && const {'print', 'debugPrint', 'log'}.contains(c.name);
        final isLogger = r != null && _loggerReceivers.hasMatch(r);
        if (!isBare && !isLogger) continue;
        final idents = <String>[];
        for (var k = c.open + 1; k < c.close; k++) {
          final t = f.tokens[k];
          if (t.isIdent) idents.add(t.text);
          if (t.isString) {
            final v = t.value ?? '';
            final m = RegExp(r'\$\{?([A-Za-z_][A-Za-z0-9_.]*)').allMatches(v);
            for (final mm in m) {
              idents.add(mm.group(1)!);
            }
          }
        }
        // Then a logged variable whose text was built from a secret in this
        // function: `final line = 'password=$password'`, or a project
        // function that returns it pasted in (`format(password: password)`).
        if (!idents.any(isSecretName) && c.close > c.open + 1) {
          final behind =
              _secretBehind(flow, f, f.text(c.open + 1, c.close - 1), c.open);
          if (behind != null) idents.add(behind);
        }
        final hit = idents.firstWhere(isSecretName, orElse: () => '');
        if (hit.isEmpty) continue;
        if (_guardedByDebug(f, c.nameIndex)) continue;
        out.add(at(f, c.nameIndex,
            '"$hit" is passed to ${r == null ? '' : '$r.'}${c.name}().',
            messageAr: '"$hit" بيتبعت لـ ${c.name}() وبيتكتب في الـ logs.'));
      }
      for (final c in f.calls({'LogInterceptor', 'PrettyDioLogger'})) {
        if (_guardedByDebug(f, c.nameIndex)) continue;
        final args = f.text(c.open, c.close).replaceAll(' ', '');
        if (args.contains('requestHeader:false') &&
            args.contains('responseHeader:false') &&
            c.name == 'LogInterceptor') {
          continue;
        }
        out.add(at(f, c.nameIndex,
            En.dartRulesIsAddedWithoutAKdebugmodeGuardAnd(value1: c.name),
            messageAr:
                Ar.dartRulesIsAddedWithoutAKdebugmodeGuardAnd(value1: c.name)));
      }
    }
    return RuleCheck(out);
  }
}

/// A secret name pasted into the text of a variable behind [text], or
/// null. Values that can't hold text (numbers, comparisons) and calls that
/// only take the secret as an argument (`signIn(email, password)`) don't
/// count.
String? _secretBehind(ValueFlow flow, DartFile f, String text, int at,
    [int depth = 0]) {
  if (depth > 4) return null;
  for (final name in flow.roots(text)) {
    for (final d in flow.definitions(name, at)) {
      final def = f.text(d.start, d.end);
      if (flow.origin(def, d.start).clean) continue;
      final pasted = _pasted(def).where(isSecretName).firstOrNull;
      if (pasted != null) return pasted;
      for (final m in RegExp(r'\b(\w+)\s*\(').allMatches(def)) {
        final fn = flow.functions?.call(m[1]!, f);
        if (fn == null) continue;
        final (file, start, end) = fn;
        final secret = _pasted(file.text(start, end))
            .where(isSecretName)
            .where((s) => RegExp('\\b${RegExp.escape(s)}\\b').hasMatch(def))
            .firstOrNull;
        if (secret != null) return secret;
      }
      final deeper = _secretBehind(flow, f, def, d.start, depth + 1);
      if (deeper != null) return deeper;
    }
  }
  return null;
}

/// Names pasted into string text: `'a=$a ${b.c}'`, or joined to a literal
/// with `+`.
Iterable<String> _pasted(String text) sync* {
  final file = DartFile('', text);
  var hasLiteral = false, joined = false;
  for (final t in file.tokens) {
    if (t.isString) {
      hasLiteral = true;
      if (!t.interpolated) continue;
      for (final e in interpolatedExpressions(t.value ?? '')) {
        yield* RegExp(r'[A-Za-z_]\w*').allMatches(e).map((m) => m[0]!);
      }
    }
    if (t.isPunct('+')) joined = true;
  }
  if (hasLiteral && joined) {
    for (final t in file.tokens) {
      if (t.isIdent) yield t.text;
    }
  }
}

/// File names that usually hold secrets.
final riskyAssetFile = RegExp(
    r'(^|/)(\.env(\.[a-z]+)?|.*service[-_]?account.*\.json|.*credentials.*\.json|.*\.(pem|p12|pfx|key|jks|keystore))$',
    caseSensitive: false);

/// Risky asset files declared in pubspec.yaml, as (path, folder) where
/// folder is the asset folder that pulled the file in, or null when the file
/// is listed directly.
List<(String, String?)> riskyAssetPaths(Project project) {
  final out = <(String, String?)>[];
  for (final a in project.assets) {
    if (riskyAssetFile.hasMatch(a)) {
      out.add((a, null));
    } else if (a.endsWith('/')) {
      for (final r in project.findFiles(
          a.substring(0, a.length - 1), riskyAssetFile.hasMatch)) {
        out.add((r, a));
      }
    }
  }
  return out;
}

class BundledSecretsRule extends Rule {
  const BundledSecretsRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-D09',
        title: Bilingual(En.dartRulesSecretFileBundledAsAnAsset,
            Ar.dartRulesSecretFileBundledAsAnAsset),
        description: Bilingual(En.dartRulesAssetsArePlainFilesInsideTheApkIpaA,
            Ar.dartRulesAssetsArePlainFilesInsideTheApkIpaA),
        fix: Bilingual(En.dartRulesRemoveTheFileFromFlutterAssetsUseDartDefine,
            Ar.dartRulesRemoveTheFileFromFlutterAssetsUseDartDefine),
        severity: Severity.high,
        masvs: ['MASVS-STORAGE-1'],
        maswe: ['MASWE-0004'],
        cwe: 'CWE-540',
        profiles: _all,
      );

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    final out = <Finding>[];
    for (final (path, folder) in riskyAssetPaths(project)) {
      if (folder == null) {
        out.add(inFile(
            'pubspec.yaml', null, En.dartRulesIsBundledAsAnAsset(path: path),
            messageAr: Ar.dartRulesIsBundledAsAnAsset(path: path)));
      } else {
        out.add(inFile(path, null,
            En.dartRulesIsBundledThroughTheAsset(path: path, folder: folder),
            messageAr: Ar.dartRulesIsBundledThroughTheAsset(
                path: path, folder: folder)));
      }
    }
    return RuleCheck(out);
  }
}

class WebViewRule extends Rule {
  const WebViewRule();

  @override
  RuleMeta get meta => const RuleMeta(
        id: 'AEG-D10',
        title: Bilingual(En.dartRulesWebviewExposesNativeBridgeOrDebugging,
            Ar.dartRulesWebviewExposesNativeBridgeOrDebugging),
        description: Bilingual(
            En.dartRulesAJavascriptChannelWithoutNavigationRestrictionsLetsAny,
            Ar.dartRulesAJavascriptChannelWithoutNavigationRestrictionsLetsAny),
        fix: Bilingual(
            En.dartRulesRestrictNavigationWithNavigationdelegateOnnavigationrequestOrShouldoverrideurlloadingToYour,
            Ar.dartRulesRestrictNavigationWithNavigationdelegateOnnavigationrequestOrShouldoverrideurlloadingToYour),
        severity: Severity.medium,
        masvs: ['MASVS-PLATFORM-2'],
        maswe: ['MASWE-0033', 'MASWE-0035'],
        cwe: 'CWE-749',
        profiles: _all,
      );

  @override
  RuleCheck check(Project project, ProfileSet profile) {
    final out = <Finding>[];
    for (final f in project.dartFiles) {
      final bridges = f.calls({
        'addJavaScriptChannel',
        'JavascriptChannel',
        'addJavaScriptHandler',
        'addJavascriptChannel'
      });
      if (bridges.isNotEmpty) {
        final restricted = f.source.contains('onNavigationRequest') ||
            f.source.contains('shouldOverrideUrlLoading');
        if (!restricted) {
          out.add(at(
              f,
              bridges.first.nameIndex,
              En.dartRulesJavascriptBridgeWithoutNavigationRestrictions(
                  value1: bridges.first.name),
              messageAr:
                  Ar.dartRulesJavascriptBridgeWithoutNavigationRestrictions(
                      value1: bridges.first.name)));
        }
      }
      for (var i = 0; i + 2 < f.tokens.length; i++) {
        final t = f.tokens[i];
        if (!t.isIdent) continue;
        final isFlag = t.text == 'isInspectable' ||
            t.text == 'setWebContentsDebuggingEnabled';
        if (!isFlag) continue;
        final window = f.text(i, (i + 4).clamp(0, f.tokens.length - 1).toInt());
        if (window.contains('true') && !_guardedByDebug(f, i)) {
          out.add(at(
              f, i, En.dartRulesWebviewDebuggingIsEnabled(value1: t.text),
              messageAr:
                  Ar.dartRulesWebviewDebuggingIsEnabled(value1: t.text)));
        }
      }
    }
    for (final s in project.androidNativeSources) {
      final m = RegExp(r'setWebContentsDebuggingEnabled\s*\(\s*true\s*\)')
          .firstMatch(s.text);
      if (m != null && !s.text.contains('BuildConfig.DEBUG')) {
        out.add(inFile(s.path, lineAt(s.text, m.start),
            En.dartRulesWebviewSetwebcontentsdebuggingenabledTrueInNativeCode,
            messageAr: Ar
                .dartRulesWebviewSetwebcontentsdebuggingenabledTrueInNativeCode));
      }
    }
    return RuleCheck(out);
  }
}

const dartRules = <Rule>[
  HardcodedSecretRule(),
  CleartextUrlRule(),
  TlsBypassRule(),
  InsecureStorageRule(),
  WeakCryptoRule(),
  StaticKeyRule(),
  InsecureRandomRule(),
  SensitiveLoggingRule(),
  BundledSecretsRule(),
  WebViewRule(),
];

/// Shared with other rule files.
bool guardedByDebug(DartFile f, int index) => _guardedByDebug(f, index);
