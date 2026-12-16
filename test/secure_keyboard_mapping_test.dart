import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_session_factory.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_layout.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_mapping.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_models.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(() => CryptoNative.authorizeUnlockedMemoryForSession(allowed: true));
  tearDown(
    () => CryptoNative.authorizeUnlockedMemoryForSession(allowed: false),
  );

  group('single-layer FFI secure keyboard mapping', () {
    _registerLayoutAndEditingTests();
    _registerMappingLifecycleTests();
  });

  test('the scalar-backed direct mapping implementation is removed', () {
    expect(
      File('lib/src/services/secure_input/secure_keyboard_mapping_direct.dart')
          .existsSync(),
      isFalse,
    );
  });
}

void _registerLayoutAndEditingTests() {
  test('every page exposes one complete charset with unique opaque tokens', () {
    final mapping = _createMapping(_randomizedConfiguration());
    for (final entry in _pageLabels.entries) {
      mapping.activatePage(entry.key);
      expect(mapping.currentPage, entry.key);
      _expectLayout(mapping, entry.value);
    }
  }, timeout: _boundedTimeout);

  test('disabled randomization preserves canonical page order', () {
    final mapping = _createMapping(_canonicalConfiguration());
    for (final entry in _pageLabels.entries) {
      mapping.activatePage(entry.key);
      expect(_labels(mapping), entry.value);
      _expectLayout(mapping, entry.value);
    }
  }, timeout: _boundedTimeout);

  test(
    'a page token edits the native credential without exposing its scalar',
    () {
      final session = _createSession();
      final mapping = _createMapping(
        _randomizedConfiguration(),
        session: session,
      )..activatePage(SecureKeyboardPage.lowercase);
      final key = mapping.keys.singleWhere(
        (candidate) => candidate.label == 'a',
      );

      mapping.insertToken(key.token);

      expect(session.snapshot.utf8Length, 1);
      expect(session.snapshot.utf16Length, 1);
      expect(session.snapshot.unicodeScalarLength, 1);
      expect(session.snapshot.cursorScalarOffset, 1);
    },
    timeout: _boundedTimeout,
  );

  test('an unknown token is rejected without changing the credential', () {
    final session = _createSession();
    final mapping = _createMapping(
      _randomizedConfiguration(),
      session: session,
    );

    expect(() => mapping.insertToken(0), throwsA(isA<CryptoNativeException>()));
    expect(session.snapshot.unicodeScalarLength, 0);
    expect(session.snapshot.cursorScalarOffset, 0);
  }, timeout: _boundedTimeout);
}

void _registerMappingLifecycleTests() {
  test('page switches reuse each page mapping for the session', () {
    final mapping = _createMapping(_randomizedConfiguration());
    final digitKeys = mapping.keys;
    mapping.activatePage(SecureKeyboardPage.lowercase);
    final letterKeys = mapping.keys;

    mapping.activatePage(SecureKeyboardPage.digits);
    expect(mapping.keys, same(digitKeys));
    mapping.activatePage(SecureKeyboardPage.lowercase);
    expect(mapping.keys, same(letterKeys));
  }, timeout: _boundedTimeout);

  test(
    'refresh replaces only the active page and preserves the credential',
    () {
      final session = _createSession();
      final mapping = _createMapping(
        _randomizedConfiguration(),
        session: session,
      );
      final digitKeys = mapping.keys;
      mapping.activatePage(SecureKeyboardPage.symbols);
      mapping.insertToken(mapping.keys.first.token);
      final symbolKeys = mapping.keys;

      mapping.refreshCurrentPage();

      expect(session.snapshot.unicodeScalarLength, 1);
      expect(mapping.keys, isNot(same(symbolKeys)));
      _expectLayout(mapping, symbolSecureKeyboardLabels);
      mapping.activatePage(SecureKeyboardPage.digits);
      expect(mapping.keys, same(digitKeys));
    },
    timeout: _boundedTimeout,
  );

  test('all public mapping operations fail consistently after disposal', () {
    final mapping = _createMapping(_randomizedConfiguration());
    mapping.dispose();

    expect(() => mapping.currentPage, throwsStateError);
    expect(() => mapping.keys, throwsStateError);
    expect(
      () => mapping.activatePage(SecureKeyboardPage.lowercase),
      throwsStateError,
    );
    expect(mapping.refreshCurrentPage, throwsStateError);
    expect(() => mapping.insertToken(1), throwsStateError);
    expect(mapping.dispose, returnsNormally);
  }, timeout: _boundedTimeout);
}

const Timeout _boundedTimeout = Timeout(Duration(minutes: 2));

final Map<SecureKeyboardPage, List<String>> _pageLabels =
    <SecureKeyboardPage, List<String>>{
      SecureKeyboardPage.digits: digitSecureKeyboardLabels,
      SecureKeyboardPage.lowercase: lowercaseLetterSecureKeyboardLabels,
      SecureKeyboardPage.uppercase: uppercaseLetterSecureKeyboardLabels,
      SecureKeyboardPage.symbols: symbolSecureKeyboardLabels,
    };

SecureKeyboardLayoutConfiguration _canonicalConfiguration() {
  return const SecureKeyboardLayoutConfiguration(
    initialPage: SecureKeyboardPage.digits,
    randomizeDigits: false,
    randomizeLetters: false,
    randomizeSymbols: false,
  );
}

SecureKeyboardLayoutConfiguration _randomizedConfiguration() {
  return const SecureKeyboardLayoutConfiguration(
    initialPage: SecureKeyboardPage.digits,
    randomizeDigits: true,
    randomizeLetters: true,
    randomizeSymbols: true,
  );
}

SecureInputSession _createSession() {
  final session = createSecureInputSession(
    kind: SensitiveValueKind.masterPassword,
    maximumUtf8Bytes: 64,
  );
  addTearDown(session.dispose);
  return session;
}

SecureKeyboardMapping _createMapping(
  SecureKeyboardLayoutConfiguration configuration, {
  SecureInputSession? session,
}) {
  final mapping = createSecureKeyboardMapping(
    target: session ?? _createSession(),
    configuration: configuration,
  );
  addTearDown(mapping.dispose);
  return mapping;
}

void _expectLayout(SecureKeyboardMapping mapping, List<String> expected) {
  expect(mapping.keys.length, expected.length);
  expect(mapping.keys.last.isSpace, isTrue);
  expect(_sorted(_labels(mapping)), _sorted(expected));
  final tokens = <int>[for (final key in mapping.keys) key.token];
  expect(tokens.every((token) => token > 0), isTrue);
  expect(tokens.toSet(), hasLength(tokens.length));
}

List<String> _labels(SecureKeyboardMapping mapping) => <String>[
  for (final key in mapping.keys) key.label,
];

List<String> _sorted(List<String> labels) => <String>[...labels]..sort();
