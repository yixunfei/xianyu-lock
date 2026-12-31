import 'dart:convert';

import 'package:cipher_vault_toolbox/src/features/password_derivation/domain/password_derivation_profile.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/infrastructure/password_derivation_backend.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/infrastructure/password_derivation_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../support/fingerprint_mapping_vectors.dart';

void main() {
  test(
    'both key files reproduce after authenticated recovery',
    verifyFingerprintMappingVectors,
    timeout: const Timeout(Duration(minutes: 2)),
  );
  test(
    'native job returns opaque deterministic credentials and supports recovery',
    () async {
      // A missing native asset is a failure, never a silently skipped security test.
      expect(CryptoNative.isSupported, isTrue);
      CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
      final backend = NativePasswordDerivationBackend();
      final short = CryptoNative.generatePasswordCredential(length: 24);
      final factor = backend.randomSecret();
      final profile = PasswordDerivationProfile(
        salt: base64Url.encode(List.filled(32, 9)).replaceAll('=', ''),
        purpose: 'native-integration',
        useBiometric: true,
      );
      final backup = backend.exportRecovery(factor, profile.salt);
      final restored = backend.restoreRecovery(
        recoveryKey: backup.recoveryKey,
        profileSalt: profile.salt,
        envelope: backup.envelope,
      );
      final results = <CryptoNativeCredentialHandle>[];
      try {
        expect(factor.equals(restored), isTrue);
        final first = await backend.derive(
          profile: profile,
          shortCredential: short,
          biometricCredential: factor,
          count: 2,
        );
        results.addAll(first);
        final second = await backend.derive(
          profile: profile,
          shortCredential: short,
          biometricCredential: restored,
          count: 1,
        );
        results.addAll(second);
        expect(first[0].equals(second[0]), isTrue);
        expect(first[0].equals(first[1]), isFalse);
        expect(first[0].unicodeScalarLength, 32);
        await expectLater(
          backend.derive(profile: profile, shortCredential: short, count: 1),
          throwsFormatException,
        );
      } finally {
        backend.cancel();
        for (final value in results) {
          value.dispose();
        }
        short.dispose();
        factor.dispose();
        restored.dispose();
        backup.dispose();
      }
    },
  );
  test('native cancellation rejects pending results', () async {
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
    final backend = NativePasswordDerivationBackend();
    final short = CryptoNative.generatePasswordCredential(length: 24);
    try {
      final pending = backend.derive(
        profile: PasswordDerivationProfile(
          salt: base64Url.encode(List.filled(32, 10)).replaceAll('=', ''),
          purpose: 'cancellation-test',
        ),
        shortCredential: short,
        count: 20,
      );
      final rejected = expectLater(
        pending,
        throwsA(isA<PasswordDerivationCancelled>()),
      );
      backend.cancel();
      await rejected;
    } finally {
      backend.cancel();
      short.dispose();
    }
  });
}
