import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';

void main() {
  group('fingerprint sidecar path protection', () {
    _registerRedirectsSidecarWhenPickerReturnsTheProtectedCarrierPath();

    _registerKeepsSidecarPathWhenItDiffersFromTheProtectedCarrier();

    _registerKeepsNullAndEmptyPickerResultsUnchanged();

    _registerRedirectsCaseOnlyPathCollisionsConservatively();

    _registerUsesFallbackSidecarNameIfRequestedSidecarNameMatchesCarrier();
  });

  group('password vault local path protection', () {
    _registerKeepsGeneratedVaultIDsOnTheLegacyFileNameShape();

    _registerHashesImportedVaultIDsThatAreUnsafeForFileNames();

    _registerResolvesImportedVaultPathsInsideTheVaultDirectory();
  });
}

void _registerRedirectsSidecarWhenPickerReturnsTheProtectedCarrierPath() {
  test('redirects sidecar when picker returns the protected carrier path', () {
    final resolved = resolveStegoFingerprintSidecarPath(
      pickedPath: p.join('C:', 'exports', 'photo_stego.png'),
      protectedCarrierPath: p.join('C:', 'exports', 'photo_stego.png'),
      sidecarFileName: 'photo_stego_fingerprint.cvtfp',
    );

    expect(resolved, p.join('C:', 'exports', 'photo_stego_fingerprint.cvtfp'));
  });
}

void _registerKeepsSidecarPathWhenItDiffersFromTheProtectedCarrier() {
  test('keeps sidecar path when it differs from the protected carrier', () {
    final pickedPath = p.join('C:', 'exports', 'photo_sidecar.cvtfp');

    final resolved = resolveStegoFingerprintSidecarPath(
      pickedPath: pickedPath,
      protectedCarrierPath: p.join('C:', 'exports', 'photo_stego.png'),
      sidecarFileName: 'photo_stego_fingerprint.cvtfp',
    );

    expect(resolved, pickedPath);
  });
}

void _registerKeepsNullAndEmptyPickerResultsUnchanged() {
  test('keeps null and empty picker results unchanged', () {
    expect(
      resolveStegoFingerprintSidecarPath(
        pickedPath: null,
        protectedCarrierPath: p.join('C:', 'exports', 'photo_stego.png'),
        sidecarFileName: 'photo_stego_fingerprint.cvtfp',
      ),
      isNull,
    );
    expect(
      resolveStegoFingerprintSidecarPath(
        pickedPath: '   ',
        protectedCarrierPath: p.join('C:', 'exports', 'photo_stego.png'),
        sidecarFileName: 'photo_stego_fingerprint.cvtfp',
      ),
      '   ',
    );
  });
}

void _registerRedirectsCaseOnlyPathCollisionsConservatively() {
  test('redirects case-only path collisions conservatively', () {
    final resolved = resolveStegoFingerprintSidecarPath(
      pickedPath: p.join('C:', 'exports', 'PHOTO_STEGO.PNG'),
      protectedCarrierPath: p.join('C:', 'exports', 'photo_stego.png'),
      sidecarFileName: 'photo_stego_fingerprint.cvtfp',
    );

    expect(resolved, p.join('C:', 'exports', 'photo_stego_fingerprint.cvtfp'));
  });
}

void _registerUsesFallbackSidecarNameIfRequestedSidecarNameMatchesCarrier() {
  test(
    'uses fallback sidecar name if requested sidecar name matches carrier',
    () {
      final resolved = resolveStegoFingerprintSidecarPath(
        pickedPath: p.join('C:', 'exports', 'carrier.cvtfp'),
        protectedCarrierPath: p.join('C:', 'exports', 'carrier.cvtfp'),
        sidecarFileName: 'carrier.cvtfp',
      );

      expect(resolved, p.join('C:', 'exports', 'carrier_fingerprint.cvtfp'));
    },
  );
}

void _registerKeepsGeneratedVaultIDsOnTheLegacyFileNameShape() {
  test('keeps generated vault IDs on the legacy file name shape', () {
    const vaultId = 'abcdefghijklmnopqrstuv';

    expect(
      resolvePasswordVaultLocalFileName(vaultId),
      'cipher_vault_$vaultId.vspvault',
    );
  });
}

void _registerHashesImportedVaultIDsThatAreUnsafeForFileNames() {
  test('hashes imported vault IDs that are unsafe for file names', () {
    final fileName = resolvePasswordVaultLocalFileName(r'..\secret/vault');

    expect(
      fileName,
      matches(RegExp(r'^cipher_vault_import_[0-9a-f]{64}\.vspvault$')),
    );
    expect(fileName, isNot(contains('..')));
    expect(fileName, isNot(contains('/')));
    expect(fileName, isNot(contains(r'\')));
  });
}

void _registerResolvesImportedVaultPathsInsideTheVaultDirectory() {
  test('resolves imported vault paths inside the vault directory', () async {
    final tempDir = await Directory.systemTemp.createTemp(
      'password-vault-paths-',
    );
    try {
      final resolved = resolvePasswordVaultLocalFilePath(
        vaultDirectoryPath: tempDir.path,
        vaultId: r'..\secret/vault',
      );

      expect(p.dirname(resolved), p.normalize(tempDir.path));
      expect(p.isWithin(tempDir.path, resolved), isTrue);
      expect(p.basename(resolved), endsWith('.vspvault'));
    } finally {
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    }
  });
}
