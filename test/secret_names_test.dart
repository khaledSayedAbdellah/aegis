import 'dart:io';

import 'package:aegis/aegis.dart';
import 'package:aegis/src/rules/dart_rules.dart' show isSecretName;
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

/// Which names hold a secret, and which rule reports a crypto key. These
/// tests were written against 2.2.0, before words inside other words were
/// told apart and before keys in constants were followed: they must keep
/// passing unchanged.
Future<AuditReport> audit(Map<String, String> files) async {
  final dir = Directory.systemTemp.createTempSync('aegis_names_');
  addTearDown(() => dir.deleteSync(recursive: true));
  ({
    'pubspec.yaml': 'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n',
    'aegis.yaml': 'profile: l2+r\n',
    ...files,
  }).forEach((path, content) {
    File(p.join(dir.path, path))
      ..parent.createSync(recursive: true)
      ..writeAsStringSync(content);
  });
  return runAudit(dir.path, offline: true);
}

List<String> found(AuditReport r, String id) => [
      for (final f in r.results.firstWhere((x) => x.meta.id == id).findings)
        '${f.file}:${f.line}'
    ];

void main() {
  test('names that hold a secret', () {
    const names = [
      // Whole words, in every spelling.
      'secret', 'token', 'password', 'passwd', 'pwd', 'jwt', 'session', //
      'otp', 'OTP', 'pin', 'cvv', 'CVV', 'ssn', 'SSN', 'iban', 'IBAN',
      'credentials', 'authorization', 'bearer',
      // Short words next to others.
      'otpCode', 'OTPCode', 'otp_code', 'otpcode', 'userOtp', 'user_otp',
      'userotp', 'smsOTP', 'verifyOtp', 'verifyOTPCode', 'OTPs', 'otp1',
      'TOTP', 'totpSecret', 'custom_otp_field2',
      'pleaseEnterValid6DigitOTPCode',
      'cvv2', 'cardCvv', 'card_cvv', 'cvvCode', 'ssnNumber', 'userSsn',
      'employee_ssn', 'employeeSSN', 'ibanNumber', 'userIban', 'customer_iban',
      'accessJwt', 'JWTs', 'jwt_signing', 'userJWT', 'newPwd', 'user_pwd',
      'pwdCheck',
      // A short word that overlaps a long one.
      'hotspotPassword', 'slotPassword', 'rootPassword', 'classSecret',
      // Long words.
      'accessToken', 'refresh_token', 'idToken', 'csrfToken', 'fcmToken',
      'deviceToken', 'userTokens', 'refreshTokens', 'adminTokens', '_token',
      'apiKey', 'api_key', 'API_KEY', 'stripeApiKey', 'secretKey',
      'privateKey', 'clientSecret', 'client_secret', 'authToken', 'authCode',
      'authHeader', 'encPassword', 'passwordConfirmation', 'cardNumber',
      'card_number', 'creditCard', 'nationalId', 'national_id', 'pinCode',
      'pin_code', 'sessionId', 'session_id', 'sessionToken', 'sessionCookie',
      'sessionData', 'userSession', 'user.session.token', 'widget.password',
    ];
    expect([
      for (final n in names)
        if (!isSecretName(n)) n
    ], isEmpty);
  });

  test('names that mention a secret and hold something else', () {
    const names = [
      'name', 'keyboard', 'spinner', 'opinion', 'shipping', 'author', //
      'tokenUrl', 'tokenType', 'tokenExpiry', 'tokenCount', 'passwordHint',
      'passwordController', 'passwordField', 'authorizationStatus',
      'isPasswordVisible', 'hasToken', 'showOtp', 'didVerifyOtp',
      'otpController', 'otpTimestamp', 'sessionCount', 'sessionExpiresAt',
      'className', 'businessName', 'processName', 'rootPath', 'screenshotPath',
      // Names of storage keys, not keys.
      'tokenKey', 'passwordKey', 'sessionKey', 'otpKey',
      // Crypto keys: AEG-D06 and AEG-D20 speak about them, not the rules
      // that ask for a secret name.
      'encryptionKey', 'aesKey', 'hmacKey', 'masterKey', 'signingKey',
      'cipherKey', 'databaseKey', 'publicKey', 'licenseKey', 'appKey',
      'serverKey',
    ];
    expect([
      for (final n in names)
        if (isSecretName(n)) n
    ], isEmpty);
  });

  test('a crypto key in plain storage is AEG-D20, a secret AEG-D04', () async {
    final r = await audit({
      'lib/a.dart': '''
Future<void> f(SharedPreferences prefs, String v) async {
  await prefs.setString('cipher_key', v);
  await prefs.setString('encryptKey', v);
  await prefs.setString('databaseKey', v);
  await prefs.setString('secret_key', v);
  await prefs.setString('encryption_key', v);
  await prefs.setString('theme', v);
}
''',
    });
    expect(
        found(r, 'AEG-D20'), ['lib/a.dart:2', 'lib/a.dart:3', 'lib/a.dart:4']);
    expect(found(r, 'AEG-D04'), ['lib/a.dart:5']);
  });

  test('AEG-D06 literals in the call, and values it cannot know', () async {
    final r = await audit({
      'lib/a.dart': '''
import 'package:encrypt/encrypt.dart' as enc;
final a = enc.Key.fromUtf8('my32lengthsupersecretnooneknows1');
final b = Key.fromBase64('bXkzMmxlbmd0aHN1cGVyc2VjcmV0bm9vbmU=');
final c = IV.fromBase16('000102030405060708090a0b0c0d0e0f');
final d = IV(Uint8List(16));
final e = Key.fromSecureRandom(32);
Key f(String key) => Key.fromUtf8(key);
Key g() => Key.fromUtf8(dotenv.env['KEY']!);
Key h() => Key.fromUtf8(const String.fromEnvironment('KEY'));
Future<Key> i(storage) async => Key.fromBase64(await storage.read(key: 'k'));
Key j() => Other.fromUtf8('my32lengthsupersecretnooneknows1');
''',
    });
    expect(found(r, 'AEG-D06'),
        ['lib/a.dart:2', 'lib/a.dart:3', 'lib/a.dart:4', 'lib/a.dart:5']);
  });

  test('AEG-D01 by name: secrets, and values that are only names', () async {
    final r = await audit({
      'lib/a.dart': '''
const apiSecret = 'q8Zr3vK1sBn7Lp2x';
const secretKey = 'q8Zr3vK1sBn7Lp2x';
const tokenKey = 'q8Zr3vK1sBn7Lp2x';
const accessToken = 'access_token';
const password = 'enter your password';
const passwordRoute = 'q8Zr3vK1sBn7Lp2x';
const userSecret = 'https://example.com/x9';
const config = {'client_secret': 'q8Zr3vK1sBn7Lp2x'};
''',
      'lib/env.g.dart': "const apiToken = 'q8Zr3vK1sBn7Lp2x';\n",
    });
    expect(found(r, 'AEG-D01'),
        ['lib/a.dart:1', 'lib/a.dart:2', 'lib/a.dart:8', 'lib/env.g.dart:1']);
  });

  test('AEG-N08 by name in Swift and TypeScript', () async {
    final r = await audit({
      'ios/Runner/A.swift': 'let apiToken = "q8Zr3vK1sBn7Lp2x"\n'
          'let tokenKey = "q8Zr3vK1sBn7Lp2x"\n'
          'let title = "q8Zr3vK1sBn7Lp2x"\n',
      'src/a.ts': 'export const apiToken = "q8Zr3vK1sBn7Lp2x";\n',
    });
    expect(found(r, 'AEG-N08'), ['ios/Runner/A.swift:1', 'src/a.ts:1']);
  });

  // New: what 2.2.0 got wrong.
  test('the letters of a secret word inside other words', () {
    const names = [
      // otp
      'rootPath', 'rootPackage', 'rootPublicKey', 'notPaid', 'notpaidCode', //
      'hotPlaces', 'hotpink', 'pivotPoint', 'slotPosition', 'spotPrice',
      'dotProduct', 'footprint', 'FOOTPRINT', 'robotParts', 'gotPositive',
      // ssn
      'businessNumber', 'businessNature', 'processNumber', 'classNotes',
      'addressNo', 'successNotice', 'inProgressNotifier', 'CSSNumericValue',
      'CSSNode', 'BUSINESSNO', 'passNumber', 'accessNotes',
      // iban, cvv, pwd, jwt
      'miniBanner', 'multiBand', 'wifiBand', 'infiniband', 'opencvVersion',
      'daiBanna',
      // The object they come from is named for a secret.
      'session.businessNumber', 'token.footprint',
    ];
    expect([
      for (final n in names)
        if (isSecretName(n)) n
    ], isEmpty);
  });

  test('a secret word that means something else, or how many', () {
    const names = [
      'cancelToken', 'CancelToken', '_cancelToken', 'dioCancelToken', //
      'cancel_token', 'CANCEL_TOKEN', 'cancelTokens', 'cancellationToken',
      'tokenizer', 'tokenize', 'Tokenizer', 'tokenizerConfig', 'passwordless',
      'passwordlessLogin', 'secretary', 'secretaryPhone', 'possession',
      // Language models and counters.
      'maxTokens', 'max_tokens', 'maxOutputTokens', 'numTokens',
      'numberOfTokens', 'promptTokens', 'completion_tokens', 'totalTokens',
      'inputTokens', 'tokensUsed', 'tokens_left', 'tokenLimit', 'tokenBudget',
      'tokenUsage', 'maxToken', 'sessions_opened', 'sessionsCompleted',
      'totalSessions',
      // Settings and numbers.
      'session_language', 'sessionLocale', 'sessionTimeout', 'sessionDuration',
      'tokenTypeId', 'otpAttempts', 'otpExpiryTimeInSeconds', 'tokenIndex',
    ];
    expect([
      for (final n in names)
        if (isSecretName(n)) n
    ], isEmpty);
  });

  test('names close to those that still hold a secret', () {
    const names = [
      // JSON converters write `oTP` for the key `OTP`.
      'oTP', 'oTPCode', 'sSN', 'jWT', 'cVV', 'iBAN', 'iBan', 'iBanNumber', //
      'customerIBan', 'customer_iBAN',
      'userotpcode', 'USEROTPCODE', 'SMSOTPCode', 'smsOTP', 'TOTPs', 'hotp',
      'USEROTP', 'rootOtp', 'slotOtpCode', 'businessSsn', 'classNameOtp',
      'hotspotPassword', 'rootPassword', 'businessToken',
      // Written together with the word after it.
      'otpdigits', 'user_ssnlast4', 'jwtclaims', 'OTPDIGITS', 'JWTclaims',
      'USER_SSNLAST4',
      // Not a count, not a cancel token.
      'adminTokens', 'accessTokens', 'refresh_tokens', 'tokens', 'sessions',
      'completionToken', 'inputToken', 'cancelTokenForAccessToken',
      'maxSessionsToken',
      'passwordlessToken', 'tokenized', 'posSession', 'clientSecretArg',
      // The object it comes from is named for a secret.
      'session.publicKey', 'token.encryptionKey',
    ];
    expect([
      for (final n in names)
        if (!isSecretName(n)) n
    ], isEmpty);
  });

  test('the rules that read names: quiet on those, loud on the rest', () async {
    final r = await audit({
      'lib/quiet.dart': """
class Order {
  static const businessNumber = 'q8Zr3vK1sBn7Lp2x';
  static const notpaidCode = 'q8Zr3vK1sBn7Lp2x';
  static const rootPublicKey = 'q8Zr3vK1sBn7Lp2x';
  Future<void> f(SharedPreferences prefs, int n) async {
    await prefs.setInt('maxTokens', n);
    await prefs.setInt('sessions_opened', n);
    await prefs.setString('session_language', 'ar');
    await prefs.setString('business_number', businessNumber);
    print('used \$tokensUsed of \$maxTokens');
    print(cancelToken);
    print(processNumber);
    Clipboard.setData(ClipboardData(text: businessNumber));
  }
}
""",
      'lib/loud.dart': """
class Login {
  static const otp = 'q8Zr3vK1sBn7Lp2x';
  Future<void> f(SharedPreferences prefs, String v) async {
    await prefs.setString('user_otp', v);
    print('code \$otpCode');
    Clipboard.setData(ClipboardData(text: customerIban));
  }
}
""",
      'ios/Runner/A.swift': 'let businessNumber = "q8Zr3vK1sBn7Lp2x"\n'
          'let userOtp = "q8Zr3vK1sBn7Lp2x"\n',
    });
    expect({
      for (final id in ['AEG-D01', 'AEG-D04', 'AEG-D08', 'AEG-D16', 'AEG-N08'])
        id: found(r, id)
    }, {
      'AEG-D01': ['lib/loud.dart:2'],
      'AEG-D04': ['lib/loud.dart:4'],
      'AEG-D08': ['lib/loud.dart:5'],
      'AEG-D16': ['lib/loud.dart:6'],
      'AEG-N08': ['ios/Runner/A.swift:2'],
    });
  });
}
