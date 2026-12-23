import 'dart:convert';

import 'package:aegis/aegis.dart';
import 'package:aegis/src/rules/dart_rules.dart'
    show isSecretName, looksLikeKeyMaterial, namesCryptoKey;
import 'package:test/test.dart';

import 'rules_test.dart' show audit, result;

/// AEG-D06 on keys that aren't written inside the call: `Key.fromUtf8(_key)`
/// and `const encryptionKey = '...'`. How a name is followed to its string is
/// in dart_constants_test.dart.
const _random = 'q8Zr3vK1sBn7Lp2x';
const _phrase = 'my32lengthsupersecretnooneknows1';

List<String> d06(AuditReport r) => [
      for (final f in result(r, 'AEG-D06').findings)
        '${f.file}:${f.line} ${f.message}'
    ];

List<String> places(AuditReport r, String id) =>
    [for (final f in result(r, id).findings) '${f.file}:${f.line}'];

String base64Of(List<int> start, int length) => base64Encode([
      ...start,
      for (var i = start.length; i < length; i++) (i * 37 + 11) % 256,
    ]);

void main() {
  group('a key in a constant that a cipher uses', () {
    test('is reported where it is written, with its name', () async {
      final r = await audit({
        'lib/vault.dart': """
import 'package:encrypt/encrypt.dart' as enc;
import 'consts.dart';

const _phrase = '$_phrase';

class Vault {
  static const _raw = 'dGhlIHNhbWUgaW4gZXZlcnkgaW5zdGFsbA==';
  final a = enc.Key.fromUtf8(_phrase);
  final b = enc.Key.fromBase64(_raw);
  final c = enc.IV.fromUtf8(Consts.start);
}
""",
        'lib/consts.dart':
            "class Consts {\n  static const start = '0001020304050607';\n}\n",
      });
      expect(d06(r), [
        'lib/consts.dart:2 The IV `start` used for encryption is fixed in '
            'the code.',
        'lib/vault.dart:4 The cryptographic key `_phrase` is a string '
            'written in the code.',
        'lib/vault.dart:7 The cryptographic key `_raw` is a string '
            'written in the code.',
      ]);
      expect(result(r, 'AEG-D06').status, RuleStatus.failed);
    });

    test('the value itself is in no report', () async {
      final r = await audit({
        // AEG-D02 reports the same line.
        'lib/a.dart': "const _k = '$_phrase', url = 'http://api.shop.com';\n"
            'final key = Key.fromUtf8(_k);\n',
      });
      expect(result(r, 'AEG-D06').findings.single.snippet,
          '_k = [redacted, 32 chars]');
      expect(places(r, 'AEG-D02'), ['lib/a.dart:1']);
      for (final lang in ['en', 'ar']) {
        for (final text in [
          renderJson(r),
          renderMarkdown(r, lang: lang),
          renderHtml(r, lang: lang),
        ]) {
          expect(text, isNot(contains(_phrase)));
        }
      }
    });

    test('once, however often it is used, and as a key before an IV', () async {
      final r = await audit({
        'lib/a.dart': "const _k = '$_phrase';\n"
            'final iv = IV.fromUtf8(_k);\n'
            'final a = Key.fromUtf8(_k);\n'
            'final b = Key.fromUtf8(_k);\n',
        'lib/b.dart': "const encryptionKey = '$_random';\n"
            'final iv = IV.fromUtf8(encryptionKey);\n',
      });
      expect(d06(r), [
        'lib/a.dart:1 The cryptographic key `_k` is a string written in '
            'the code.',
        'lib/b.dart:1 The cryptographic key `encryptionKey` is a string '
            'written in the code.',
      ]);
    });

    test('is left to AEG-D01 when that rule reports the string', () async {
      final r = await audit({
        'lib/a.dart': "const secretKey = '$_random';\n"
            'final a = Key.fromUtf8(secretKey);\n'
            // AEG-D01 takes words for a text, AEG-D06 knows how it is used.
            "const appSecret = 'only-words-in-this-one';\n"
            'final b = Key.fromUtf8(appSecret);\n',
      });
      expect(places(r, 'AEG-D01'), ['lib/a.dart:1']);
      expect(places(r, 'AEG-D06'), ['lib/a.dart:3']);
    });

    test('in a generated file', () async {
      final r = await audit({
        'lib/env.dart': "part 'env.g.dart';\n"
            'abstract class Env {\n  static const String k = _Env.k;\n}\n',
        'lib/env.g.dart': "part of 'env.dart';\n"
            "class _Env {\n  static const String k = '$_phrase';\n}\n",
        'lib/main.dart': "import 'env.dart';\n"
            'final key = Key.fromUtf8(Env.k);\n',
      });
      expect(places(r, 'AEG-D06'), ['lib/env.g.dart:3']);
    });

    test('not when it is read, passed in or made at run time', () async {
      final r = await audit({
        'lib/a.dart': """
const _k = 'vault';
Future<Key> load(FlutterSecureStorage storage) async {
  final saved = await storage.read(key: _k);
  return Key.fromBase64(saved!);
}
Key of(String _k) => Key.fromUtf8(_k);
Key env() => Key.fromUtf8(const String.fromEnvironment('KEY'));
final made = Key.fromSecureRandom(32);
final widget = SizedBox(key: Key(_k));
final other = Label.fromUtf8(_k);
""",
      });
      expect(d06(r), isEmpty);
      expect(result(r, 'AEG-D06').status, RuleStatus.passed);
    });

    test('aegis:ignore on its line hides it', () async {
      final r = await audit({
        'lib/a.dart': '// aegis:ignore AEG-D06 reason:"public by design"\n'
            "const _k = '$_phrase';\n"
            'final a = Key.fromUtf8(_k);\n',
      });
      expect(d06(r), isEmpty);
      expect(result(r, 'AEG-D06').suppressed, 1);
    });
  });

  group('a key by its name', () {
    test('names of encryption and signing keys', () {
      const names = [
        'encryptionKey', '_encryptionKey', 'kEncryptionKey', //
        'ENCRYPTION_KEY', 'encryption_key', 'encryption-key',
        'dataEncryptionKey', 'encryptKey', 'encryptorKey', 'decryptionKey',
        'decryptKey', 'encKey', 'enc_key', 'cryptKey', 'cryptoKey', 'cipherKey',
        'aesKey', 'AESKey', 'kAESKey', 'AES_KEY', 'aes256Key', 'aes_256_key',
        'AES256_KEY', 'hmacKey', 'HMAC_KEY', 'symmetricKey', 'masterKey',
        'signingKey', 'urlSigningKey', 'encryptionKeyBase64',
        'aes_key_b64', 'aesKeyHex', 'encryptionKeyString', 'config.aesKey',
      ];
      expect([
        for (final n in names)
          if (!namesCryptoKey(n)) n
      ], isEmpty);
      // AEG-D01 and AEG-D20 keep their share.
      expect([
        for (final n in names)
          if (isSecretName(n)) n
      ], isEmpty);
    });

    test('names of other keys, and of what belongs to a key', () {
      const names = [
        'key', 'publicKey', 'publicEncryptionKey', 'encryptionPublicKey', //
        'appKey', 'sdkKey', 'serverKey', 'clientKey', 'licenseKey', 'mapsKey',
        'storageKey', 'themeKey', 'tokenKey', 'databaseKey', 'hiveKey',
        'encryptionKeyName', 'encryptionKeyAlias', 'encryptionKeyId',
        'masterKeyAlias', 'aesKeySize', 'encryptionKeyLength', 'signingKeyId',
        'encryption', 'aesMode', 'hmac', 'encryptedKeys', 'keyboard',
        // `aes` and `enc` inside other words.
        'silencKey', 'caesKey', 'webmasterKey', 'designingKey', 'monkeyKey',
      ];
      expect([
        for (final n in names)
          if (namesCryptoKey(n)) n
      ], isEmpty);
    });

    test('values that can be a key', () {
      final values = [
        _random,
        _phrase,
        'P@ssw0rd!For%Acme#2024',
        'my2024supersecretkeyforthevault',
        '550e8400-e29b-41d4-a716-446655440000',
        '3f9a1c7be2d84560917fae3c5b2d6e08',
        // 16, 24 and 32 bytes.
        for (final n in [16, 24, 32]) base64Of([], n),
        // Random bytes that begin like DER, or as long as DER would be.
        base64Of([0x30, 0x59, 0x30], 32),
        base64Of([0x31, 0x1E, 0x30], 32),
        // Private keys: PKCS#8, PKCS#1 and SEC 1.
        base64Of([0x30, 0x82, 0x01, 0x51, 0x02, 0x01, 0x00, 0x30], 341),
        base64Of([0x30, 0x82, 0x02, 0x5C, 0x02, 0x01, 0x00, 0x02], 608),
        base64Of([0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20], 121),
      ];
      expect([
        for (final v in values)
          if (!looksLikeKeyMaterial(v, 'encryptionKey')) v
      ], isEmpty);
    });

    test('values that name, describe or point to a key', () {
      final values = [
        // Too short, or not random.
        '', 'q8Zr3vK1', 'aaaaaaaaaaaaaaaa', '0000000000000000', //
        '0101010101010101010101',
        // Names of storage keys, aliases, headers and files.
        'encryption_key', 'encryptionKey', 'hive_encryption_key_v2',
        'com.acme.vault.master_key', 'MyAppMasterKeyAlias',
        'TheAliasOfTheMasterKeyOfTheVault',
        '_androidx_security_master_key_', 'signing-key-2024-01',
        'x-amz-server-side-encryption-customer-key-MD5',
        'assets/keys/encryption_key.pem', 'SETTINGS.VAULT.KEY_4_DIGITS',
        'app:vault:aes256:key#1',
        // Texts.
        'Enter the encryption key', 'مفتاح التشفير بتاع الخزنة',
        'Clé_de_chiffrement_n1',
        // Filled in by a build, and examples.
        '{{ENCRYPTION_KEY}}', '%AES_KEY_BASE64%', '#{aes_key_base64}#',
        'your-32-character-key-goes-here1', 'changeme-q8Zr3vK1sBn7Lp2x',
        // Where a key is.
        'https://kms.acme.com/v1/keys/q8Zr3vK1',
        // Public: SubjectPublicKeyInfo of RSA, EC and Ed25519, PKCS#1, an
        // X.509 certificate.
        base64Of([0x30, 0x82, 0x01, 0x22, 0x30, 0x0D, 0x06, 0x09], 294),
        base64Of([0x30, 0x59, 0x30, 0x13, 0x06, 0x07], 91),
        base64Of([0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70], 44),
        base64Of([0x30, 0x82, 0x01, 0x0A, 0x02, 0x82, 0x01, 0x01, 0x00], 270),
        base64Of([0x30, 0x82, 0x02, 0x58, 0x30, 0x82, 0x01, 0xC1], 604),
        // Exponent and modulus, and a certificate's fingerprint.
        '10001|C3A9F0157B2E4D68A1B2C3D4E5F60718',
        List.generate(20, (i) => (i * 37 + 160) % 256)
            .map((b) => b.toRadixString(16).padLeft(2, '0').toUpperCase())
            .join(':'),
      ];
      expect([
        for (final v in values)
          if (looksLikeKeyMaterial(v, 'encryptionKey')) v
      ], isEmpty);
      const name = 'customerAes256EncryptionKey';
      expect(looksLikeKeyMaterial(name, name), isFalse);
      expect(looksLikeKeyMaterial('customer_aes256_encryption_key', name),
          isFalse);
    });

    test('is reported in every place a value gets a name', () async {
      final r = await audit({
        'lib/a.dart': """
const encryptionKey = '$_random';
class Config {
  static const String _aesKey = '$_phrase';
  void f(Map<String, String> m) {
    m['hmac_key'] = '$_random';
    sign(url, signingKey: '$_random');
    save({'masterKey': '$_random'});
  }
}
void open({String cipherKey = '$_random'}) {}
""",
        'lib/env.g.dart': "class _Env {\n  static const cryptoKey = '$_random';"
            '\n}\n',
      });
      expect(places(r, 'AEG-D06'), [
        for (final line in [1, 3, 5, 6, 7, 10]) 'lib/a.dart:$line',
        'lib/env.g.dart:2',
      ]);
      expect(places(r, 'AEG-D01'), isEmpty);
      final first = result(r, 'AEG-D06').findings.first;
      expect(first.message,
          'The cryptographic key `encryptionKey` is a string written in the code.');
      expect(first.messageAr,
          'مفتاح التشفير `encryptionKey` string مكتوب في الكود.');
      expect(first.snippet, 'encryptionKey = [redacted, 16 chars]');
    });

    test('not when the value is a name, a text or built', () async {
      final r = await audit({
        'lib/a.dart': """
const encryptionKey = 'hive_encryption_key_v2';
const masterKeyAlias = '$_random';
const encryptionPublicKey = '$_random';
const labels = {'encryptionKey': 'Enter the encryption key of your vault'};
final aesKey = 'q8Zr3vK1sBn7Lp2x\$suffix';
final signingKey = const String.fromEnvironment('SIGNING_KEY_q8Zr3vK1sBn7Lp2x');
bool ok(String cipherKey) => cipherKey == '$_random';
""",
      });
      expect(d06(r), isEmpty);
    });
  });

  test('AEG-D06 in Kotlin keeps its own message', () async {
    final r = await audit({
      'lib/main.dart': 'void main() {}\n',
      'android/app/src/main/AndroidManifest.xml':
          '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
              '<application/></manifest>',
      'android/app/src/main/kotlin/A.kt': '''
class A {
  private val aesKey = "$_phrase"
  fun key() = SecretKeySpec(aesKey.toByteArray(), "AES")
}
''',
    });
    expect(d06(r), [
      'android/app/src/main/kotlin/A.kt:2 The key `aesKey` used for encryption '
          'is a string written in the code.'
    ]);
  });
}
