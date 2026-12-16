import 'dart:convert';

import 'package:cipher_vault_toolbox/src/core/crypto/crypto_types.dart';
import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/symmetric_crypto_stage_engine.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/domain/password_derivation_profile.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _suiteTest();
  test('public profile round trip preserves all derivation inputs', () {
    final source = profile();
    final restored = PasswordDerivationProfile.decode(source.encode());
    expect(restored.toJson(), source.toJson());
    expect(restored.toJson().keys, isNot(contains('count')));
    expect(restored.toJson().keys, isNot(contains('password')));
    final reordered = Map.fromEntries(
      source.toJson().entries.toList().reversed,
    );
    expect(
      PasswordDerivationProfile.decode(jsonEncode(reordered)).encode(),
      source.encode(),
    );
  });
  test('rejects downgrade and malformed configuration', () {
    for (final entry in <String, Object>{
      'version': 2,
      'revision': 0,
      'length': 15,
      'requiredClasses': 16,
      'stages': [0, 0],
      'purpose': '',
      'alphabet': 'ab',
      'salt': 'not-a-salt',
      'useMaster': 'true',
      'kdf': {'memoryKib': 1024, 'iterations': 1, 'parallelism': 1},
    }.entries) {
      final changed = {...profile().toJson(), entry.key: entry.value};
      expect(
        () => PasswordDerivationProfile.decode(jsonEncode(changed)),
        throwsFormatException,
        reason: entry.key,
      );
    }
    expect(
      () => PasswordDerivationProfile.decode(
        jsonEncode({...profile().toJson(), 'extra': true}),
      ),
      throwsFormatException,
    );
  });
  test('does not normalize secrets, silently trim identifiers, or mutate stage order', () {
    final source = PasswordDerivationProfile(
      salt: profile().salt,
      purpose: ' site ',
      account: 'Ａ',
      stages: [2, 0],
    );
    final restored = PasswordDerivationProfile.decode(source.encode());
    expect(restored.purpose, ' site ');
    expect(restored.stages, [2, 0]);
    expect(() => restored.stages.add(7), throwsUnsupportedError);
  });
  test('accepts Unicode scalar alphabet and rejects malformed Unicode', () {
    final source = PasswordDerivationProfile(
      salt: profile().salt,
      purpose: '站点',
      alphabet: 'aA2🙂',
      requiredClasses: 15,
    );
    expect(() => source.validate(), returnsNormally);
    final malformed = PasswordDerivationProfile(
      salt: profile().salt,
      purpose: '\ud800',
    );
    expect(() => malformed.validate(), throwsFormatException);
    final badAlphabet = PasswordDerivationProfile(
      salt: profile().salt,
      purpose: 'site',
      alphabet: 'aA2\ud800',
    );
    expect(() => badAlphabet.validate(), throwsFormatException);
  });
}

PasswordDerivationProfile profile() => PasswordDerivationProfile(
  salt: base64Url.encode(List.filled(32, 7)).replaceAll('=', ''),
  purpose: 'example.com',
  account: 'alice',
  useMaster: true,
  useBiometric: true,
);

void _suiteTest() {
  test(
    'all existing algorithm presets map to valid ordered derivation stages',
    () {
      for (final algorithm in ToolboxCryptoAlgorithm.values) {
        final expected = stagesFor(
          algorithm,
          cascade: ToolboxCryptoCascadeCipher.values,
        ).map((stage) => stage.nativeAlgorithm.id).toList();
        final configured = PasswordDerivationProfile(
          salt: profile().salt,
          purpose: 'suite-check',
          stages: expected,
        );
        expect(
          () => configured.validate(),
          returnsNormally,
          reason: algorithm.name,
        );
        expect(
          PasswordDerivationProfile.decode(configured.encode()).stages,
          expected,
        );
      }
    },
  );
}
