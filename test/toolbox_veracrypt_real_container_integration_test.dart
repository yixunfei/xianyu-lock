import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_crypto.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_service.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  _registerExternalContainerTest();
  _registerInteropFixtureTest();
}

void _registerExternalContainerTest() {
  final containerPath = Platform.environment['VERACRYPT_TEST_CONTAINER'];
  final passphrase = Platform.environment['VERACRYPT_TEST_PASSPHRASE'];
  final expectedName = Platform.environment['VERACRYPT_TEST_EXPECTED_NAME'];
  final configured =
      containerPath != null &&
      containerPath.isNotEmpty &&
      passphrase != null &&
      passphrase.isNotEmpty;

  test(
    'auto-unlocks and indexes an externally populated VeraCrypt container',
    () async {
      final file = File(containerPath!);
      expect(await file.exists(), isTrue);
      final service = ToolboxVeraCryptService();
      final opened = await service.openAutoSession(
        file: file,
        credential: createAutoDisposedNativeTestCredential(passphrase!),
      );
      expect(opened.success, isTrue);
      final session = opened.session!;
      try {
        final volume = await session.openFat32Volume();
        final index = await ToolboxVeraCryptDirectoryIndex.build(
          volume: volume,
        );
        expect(index.directoryCount, greaterThan(0));
        if (expectedName != null && expectedName.isNotEmpty) {
          expect(index.find(<String>[expectedName]), isNotNull);
        }
      } finally {
        await session.close();
      }
    },
    skip: configured
        ? false
        : 'Set VERACRYPT_TEST_CONTAINER and VERACRYPT_TEST_PASSPHRASE.',
  );
}

void _registerInteropFixtureTest() {
  final outputPath = Platform.environment['VERACRYPT_INTEROP_OUTPUT'];
  final outerPassphrase =
      Platform.environment['VERACRYPT_INTEROP_OUTER_PASSPHRASE'];
  final hiddenPassphrase =
      Platform.environment['VERACRYPT_INTEROP_HIDDEN_PASSPHRASE'];
  final createConfigured =
      outputPath != null &&
      outputPath.isNotEmpty &&
      outerPassphrase != null &&
      outerPassphrase.isNotEmpty &&
      hiddenPassphrase != null &&
      hiddenPassphrase.isNotEmpty;
  test(
    'creates a persistent outer and hidden interoperability fixture',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'cvt_veracrypt_interop_sources_',
      );
      try {
        final outerBytes = Uint8List.fromList('outer-veracrypt-file'.codeUnits);
        final hiddenBytes = Uint8List.fromList(
          'hidden-veracrypt-file'.codeUnits,
        );
        final outerSource = File(
          '${directory.path}${Platform.pathSeparator}OUTER.TXT',
        );
        final hiddenSource = File(
          '${directory.path}${Platform.pathSeparator}HIDDEN.TXT',
        );
        await outerSource.writeAsBytes(outerBytes, flush: true);
        await hiddenSource.writeAsBytes(hiddenBytes, flush: true);
        final output = File(outputPath!);
        if (await output.exists()) {
          await output.delete();
        }
        final result = await ToolboxVeraCryptService().createContainerFile(
          request: ToolboxVeraCryptCreateFileRequest(
            destinationPath: output.path,
            totalSize: 32 * 1024 * 1024,
            credential: createAutoDisposedNativeTestCredential(
              outerPassphrase!,
            ),
            files: <ToolboxVeraCryptCreateFileSource>[
              _source(outerSource, outerBytes),
            ],
            kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
            hiddenVolume: ToolboxVeraCryptHiddenVolumeCreateRequest(
              size: 8 * 1024 * 1024,
              credential: createAutoDisposedNativeTestCredential(
                hiddenPassphrase!,
              ),
              files: <ToolboxVeraCryptCreateFileSource>[
                _source(hiddenSource, hiddenBytes),
              ],
              kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
            ),
          ),
        );
        expect(result.hiddenVolume, isNotNull);
        expect(await output.length(), 32 * 1024 * 1024);
      } finally {
        await directory.delete(recursive: true);
      }
    },
    skip: createConfigured
        ? false
        : 'Set VERACRYPT_INTEROP_OUTPUT and both passphrase variables.',
  );
}

ToolboxVeraCryptCreateFileSource _source(File file, Uint8List bytes) {
  return ToolboxVeraCryptCreateFileSource(
    path: file.absolute.path,
    name: file.uri.pathSegments.last,
    size: bytes.length,
    expectedSha256: Uint8List.fromList(sha256.convert(bytes).bytes),
  );
}
