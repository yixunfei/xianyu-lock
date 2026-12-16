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

  group('FFI secure keyboard mapping', () {
    _registerSingleLayerFfiTests();
    _registerLayeredFfiTests();
    _registerFfiCacheTests();
  });
  _registerConfigurationValidationTests();
}

void _registerSingleLayerFfiTests() {
  test('every page preserves its exact character set and opaque tokens', () {
    final mapping = _createMapping(_singleLayerConfiguration());
    for (final entry in _pageLabels.entries) {
      mapping.activatePage(entry.key);
      expect(mapping.currentPage, entry.key);
      _expectSingleLayerLayout(mapping, entry.value, opaqueTokens: true);
    }
  }, timeout: _boundedTimeout);
}

void _registerLayeredFfiTests() {
  for (final layerCount in <int>[2, 3, 4]) {
    test('$layerCount layers preserve a full independent charset per page', () {
      final mapping = _createMapping(
        _randomizedConfiguration(layerCount: layerCount),
      );
      for (final entry in _pageLabels.entries) {
        mapping.activatePage(entry.key);
        _expectLayeredLayout(mapping, entry.value, layerCount);
      }
    }, timeout: _boundedTimeout);
  }

  test('a non-primary layer token inserts its own valid page character', () {
    final session = _createSession();
    final mapping = _createMapping(
      _randomizedConfiguration(layerCount: 2),
      session: session,
    )..activatePage(SecureKeyboardPage.lowercase);
    final glyph = mapping.keys.first.layers[1];

    expect(lowercaseLetterSecureKeyboardLabels, contains(glyph.label));
    mapping.insertToken(glyph.token);

    expect(session.snapshot.unicodeScalarLength, 1);
  }, timeout: _boundedTimeout);

  test('layer scope independently selects which page families are layered', () {
    final mapping = _createMapping(
      const SecureKeyboardLayoutConfiguration(
        initialPage: SecureKeyboardPage.digits,
        randomizeDigits: true,
        randomizeLetters: false,
        randomizeSymbols: false,
        layerCount: 3,
        layerScope: SecureKeyboardLayerScope.digitsOnly,
      ),
    );

    _expectLayeredLayout(mapping, digitSecureKeyboardLabels, 3);
    mapping.activatePage(SecureKeyboardPage.lowercase);
    _expectSingleLayerLayout(
      mapping,
      lowercaseLetterSecureKeyboardLabels,
      opaqueTokens: true,
    );
    mapping.activatePage(SecureKeyboardPage.symbols);
    _expectSingleLayerLayout(
      mapping,
      symbolSecureKeyboardLabels,
      opaqueTokens: true,
    );
  }, timeout: _boundedTimeout);
}

void _registerFfiCacheTests() {
  test('page switches reuse the layout generated for this session', () {
    final mapping = _createMapping(_randomizedConfiguration());
    final digitTokens = _tokens(mapping);
    mapping.activatePage(SecureKeyboardPage.lowercase);
    final letterTokens = _tokens(mapping);

    mapping.activatePage(SecureKeyboardPage.digits);
    expect(_tokens(mapping), digitTokens);
    mapping.activatePage(SecureKeyboardPage.lowercase);
    expect(_tokens(mapping), letterTokens);
  }, timeout: _boundedTimeout);

  test(
    'refresh replaces only the current page and keeps the credential intact',
    () {
      final session = _createSession();
      final mapping = _createMapping(
        _randomizedConfiguration(layerCount: 3),
        session: session,
      );
      final digitTokens = _tokens(mapping);
      mapping.activatePage(SecureKeyboardPage.symbols);
      mapping.insertToken(mapping.keys.first.layers.first.token);
      final oldSymbolTokens = _tokens(mapping);

      mapping.refreshCurrentPage();

      expect(session.snapshot.unicodeScalarLength, 1);
      expect(_tokens(mapping), isNot(oldSymbolTokens));
      _expectLayeredLayout(mapping, symbolSecureKeyboardLabels, 3);
      mapping.activatePage(SecureKeyboardPage.digits);
      expect(_tokens(mapping), digitTokens);
    },
    timeout: _boundedTimeout,
  );
}

void _registerConfigurationValidationTests() {
  test('configuration rejects invalid or partially randomized layers', () {
    final session = _createSession();
    for (final layerCount in <int>[0, 5]) {
      expect(
        () => createSecureKeyboardMapping(
          target: session,
          configuration: _randomizedConfiguration(layerCount: layerCount),
        ),
        throwsRangeError,
      );
    }
    expect(
      () => createSecureKeyboardMapping(
        target: session,
        configuration: const SecureKeyboardLayoutConfiguration(
          initialPage: SecureKeyboardPage.digits,
          randomizeDigits: true,
          randomizeLetters: false,
          randomizeSymbols: true,
          layerCount: 2,
        ),
      ),
      throwsArgumentError,
    );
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

SecureKeyboardLayoutConfiguration _singleLayerConfiguration() {
  return const SecureKeyboardLayoutConfiguration(
    initialPage: SecureKeyboardPage.digits,
    randomizeDigits: true,
    randomizeLetters: false,
    randomizeSymbols: true,
  );
}

SecureKeyboardLayoutConfiguration _randomizedConfiguration({
  int layerCount = 1,
}) {
  return SecureKeyboardLayoutConfiguration(
    initialPage: SecureKeyboardPage.digits,
    randomizeDigits: true,
    randomizeLetters: true,
    randomizeSymbols: true,
    layerCount: layerCount,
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

void _expectSingleLayerLayout(
  SecureKeyboardMapping mapping,
  List<String> expected, {
  required bool opaqueTokens,
}) {
  expect(mapping.keys.length, expected.length);
  expect(mapping.keys.last.isSpace, isTrue);
  expect(mapping.keys.every((key) => key.layers.isEmpty), isTrue);
  expect(_sortedContent(_labels(mapping)), _sortedContent(expected));
  if (opaqueTokens) {
    final tokens = _tokens(mapping);
    expect(tokens.every((token) => token > 0), isTrue);
    expect(tokens.toSet().length, tokens.length);
  }
}

void _expectLayeredLayout(
  SecureKeyboardMapping mapping,
  List<String> expected,
  int layerCount, {
  bool opaqueTokens = true,
}) {
  final keys = mapping.keys;
  expect(keys.length, expected.length);
  expect(keys.every((key) => key.layers.length == layerCount), isTrue);
  for (final key in keys) {
    expect(
      key.layers.map((glyph) => glyph.label).toSet(),
      hasLength(layerCount),
      reason: 'Every visible layer in one key must show a distinct character.',
    );
  }
  for (var layer = 0; layer < layerCount; layer += 1) {
    final labels = <String>[for (final key in keys) key.layers[layer].label];
    expect(_sortedLayout(labels), _sortedLayout(expected));
  }
  final spaceSlots = <int>{
    for (var layer = 0; layer < layerCount; layer += 1)
      keys.indexWhere((key) => key.layers[layer].label == ' '),
  };
  expect(spaceSlots, hasLength(layerCount));
  final layerContents = <List<String>>[
    for (var layer = 0; layer < layerCount; layer += 1)
      <String>[for (final key in keys) key.layers[layer].label],
  ];
  for (var left = 0; left < layerContents.length; left += 1) {
    for (var right = left + 1; right < layerContents.length; right += 1) {
      expect(
        _isCyclicRotation(layerContents[left], layerContents[right]),
        isFalse,
        reason: 'Layer $left must not be a rotation of layer $right.',
      );
    }
  }
  if (opaqueTokens) {
    final tokens = _tokens(mapping);
    expect(tokens.every((token) => token > 0), isTrue);
    expect(tokens.toSet().length, tokens.length);
  }
}

List<int> _tokens(SecureKeyboardMapping mapping) => <int>[
  for (final key in mapping.keys)
    if (key.layers.isEmpty)
      key.token
    else
      for (final glyph in key.layers) glyph.token,
];

List<String> _labels(SecureKeyboardMapping mapping) => <String>[
  for (final key in mapping.keys) key.label,
];

List<String> _sortedContent(List<String> labels) {
  return <String>[...labels.take(labels.length - 1)]..sort();
}

List<String> _sortedLayout(List<String> labels) => <String>[...labels]..sort();

bool _isCyclicRotation(List<String> left, List<String> right) {
  if (left.length != right.length || left.isEmpty) {
    return false;
  }
  for (var shift = 0; shift < left.length; shift += 1) {
    var matches = true;
    for (var index = 0; index < left.length; index += 1) {
      if (left[index] != right[(index + shift) % right.length]) {
        matches = false;
        break;
      }
    }
    if (matches) {
      return true;
    }
  }
  return false;
}
