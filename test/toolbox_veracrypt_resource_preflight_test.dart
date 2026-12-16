import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_crypto.dart';
import 'package:cipher_vault_toolbox/src/ui/features/veracrypt/veracrypt_security_work.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  _registerVeraCryptUnlockResourcePreflightTests();
  _registerVeraCryptCreateMetadataPreflightTests();
  _registerVeraCryptCreateNameValidationTests();
}

void _registerVeraCryptUnlockResourcePreflightTests() {
  group('VeraCrypt native credential resource preflight', () {
    test('oversized native credential starts zero header KDF attempts', () {
      final credential = createAutoDisposedNativeTestCredential(
        List<String>.filled(
          ToolboxVeraCryptService.maxPassphraseBytes + 1,
          'p',
        ).join(),
      );
      final service = ToolboxVeraCryptService();

      final result = service.attemptHeaderUnlockBytes(
        headerBytes: Uint8List(ToolboxVeraCryptService.headerSize),
        credential: credential,
        iterationOverrideForTesting: null,
        argon2MemoryKiBOverrideForTesting: null,
      );

      expect(
        result.status,
        ToolboxVeraCryptHeaderUnlockStatus.unsupportedMaterial,
      );
      expect(result.attemptedKdfs, isEmpty);
      expect(
        () => service.buildSyntheticAesXtsHeaderForTesting(
          credential: credential,
          kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        ),
        throwsArgumentError,
      );
    });

    test('PIM text is bounded and converted to an integer at the UI edge', () {
      expect(parseVeraCryptPimInput(''), 0);
      expect(parseVeraCryptPimInput('   '), 0);
      expect(parseVeraCryptPimInput(' 5000 '), 5000);
      expect(parseVeraCryptPimInput('5001'), isNull);
      expect(parseVeraCryptPimInput('12e3'), isNull);
      expect(
        parseVeraCryptPimInput(List<String>.filled(4096, '9').join()),
        isNull,
      );
    });

    test('risk assessment consumes native metadata rather than plaintext', () {
      final weak = assessVeraCryptCreateRisk(
        credentialUnicodeScalars: 12,
        pim: 0,
      );
      final strong = assessVeraCryptCreateRisk(
        credentialUnicodeScalars: 24,
        pim: 0,
      );

      expect(weak.weakPassphrase, isTrue);
      expect(weak.requiresConfirmation, isTrue);
      expect(strong.weakPassphrase, isFalse);
    });

    test('unlock summary consumes presence and validated PIM status only', () {
      final summary = ToolboxVeraCryptService().summarizeUnlockMaterialPresence(
        hasPassphrase: true,
        pimStatus: ToolboxVeraCryptPimStatus.invalid,
      );

      expect(summary.hasPassphrase, isTrue);
      expect(summary.pimStatus, ToolboxVeraCryptPimStatus.invalid);
      expect(summary.canAttemptFutureHeaderUnlock, isFalse);
    });
  });
}

void _registerVeraCryptCreateMetadataPreflightTests() {
  group('VeraCrypt create source metadata preflight', () {
    test('513 create files are rejected before any name or file read', () {
      var nameReads = 0;
      final lazyNames = Iterable<String>.generate(513, (index) {
        nameReads += 1;
        return 'source_$index.bin';
      });

      expect(
        () => validateVeraCryptCreateSourceMetadataForTesting(
          fileCount: 513,
          names: lazyNames,
        ),
        throwsArgumentError,
      );
      expect(nameReads, 0);

      final credential = createAutoDisposedNativeTestCredential(
        'bounded test credential',
      );
      final files = List<ToolboxVeraCryptCreateFileInput>.generate(
        513,
        (index) => ToolboxVeraCryptCreateFileInput(
          name: 'source_$index.bin',
          bytes: Uint8List(0),
        ),
      );
      expect(
        () => ToolboxVeraCryptService().createContainerBytes(
          credential: credential,
          files: files,
          iterationOverrideForTesting: 1,
        ),
        throwsArgumentError,
      );
    });

    test('create basenames use strict Unicode and a 255-byte UTF-8 cap', () {
      final exactAscii = List<String>.filled(255, 'a').join();
      final exactMultibyte = '${List<String>.filled(127, '\u00e9').join()}a';
      final exactSupplementary =
          '${List<String>.filled(63, '\u{1f512}').join()}abc';

      expect(
        ToolboxVeraCryptService.validateCreateFileNameResource(exactAscii),
        255,
      );
      expect(
        ToolboxVeraCryptService.validateCreateFileNameResource(exactMultibyte),
        255,
      );
      expect(
        ToolboxVeraCryptService.validateCreateFileNameResource(
          exactSupplementary,
        ),
        255,
      );

      for (final invalid in <String>[
        List<String>.filled(256, 'a').join(),
        List<String>.filled(128, '\u00e9').join(),
        List<String>.filled(64, '\u{1f512}').join(),
        '\ud800',
        '\udc00',
        '\ud800a',
        'folder/source.bin',
        'folder\\source.bin',
        'bad\u0000name.bin',
        '   ',
        '.',
        '..',
      ]) {
        expect(
          () => ToolboxVeraCryptService.validateCreateFileNameResource(invalid),
          throwsArgumentError,
          reason: 'unexpectedly accepted ${invalid.codeUnits}',
        );
      }
    });
  });
}

void _registerVeraCryptCreateNameValidationTests() {
  group('VeraCrypt create source metadata preflight', () {
    test('service revalidates malformed names before container work', () {
      final credential = createAutoDisposedNativeTestCredential(
        'bounded test credential',
      );
      for (final invalid in <String>['\ud800', 'folder/source.bin']) {
        expect(
          () => ToolboxVeraCryptService().createContainerBytes(
            credential: credential,
            files: <ToolboxVeraCryptCreateFileInput>[
              ToolboxVeraCryptCreateFileInput(
                name: invalid,
                bytes: Uint8List(0),
              ),
            ],
            iterationOverrideForTesting: 1,
          ),
          throwsArgumentError,
        );
      }
    });
  });
}
