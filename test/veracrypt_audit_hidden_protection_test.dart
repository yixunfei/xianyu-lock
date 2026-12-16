@Tags(<String>['slow'])
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_service.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/service/veracrypt_hidden_protection.dart';

Future<ToolboxVeraCryptCreateFileSource> source(
  Directory directory,
  String path,
  String name,
  Uint8List bytes,
) async {
  final file = File('${directory.path}${Platform.pathSeparator}$path');
  await file.writeAsBytes(bytes, flush: true);
  return ToolboxVeraCryptCreateFileSource(
    path: file.absolute.path,
    name: name,
    size: bytes.length,
    expectedSha256: Uint8List.fromList(sha256.convert(bytes).bytes),
  );
}

Future<ToolboxVeraCryptUnlockedSession> unlock(
  ToolboxVeraCryptService service,
  File container,
  CryptoNativeCredentialHandle credential,
  ToolboxVeraCryptVolumeTarget target, {
  bool writable = false,
}) async {
  final result = writable
      ? await service.openWritableSessionForTesting(
          file: container,
          credential: credential,
          pim: 1,
          hiddenProtection: VeraCryptHiddenProtection(
            credential: createAutoDisposedNativeTestCredential('audit-hidden'),
            pim: 1,
          ),
        )
      : await service.openSession(
          file: container,
          credential: credential,
          volumeTarget: target,
          pim: 1,
        );
  expect(result.success, isTrue, reason: '${result.status}');
  return result.session!;
}

Future<void> _verifyHiddenContents(
  ToolboxVeraCryptService service,
  File container,
  Uint8List expected,
) async {
  final session = await unlock(
    service,
    container,
    createAutoDisposedNativeTestCredential('audit-hidden'),
    ToolboxVeraCryptVolumeTarget.hidden,
  );
  try {
    final volume = await session.openFat32Volume();
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final entry = root.entries.singleWhere(
      (e) => e.displayName == 'secret.txt',
    );
    expect((await volume.readFile(entry: entry)).bytes, expected);
  } finally {
    await session.close();
  }
}

void main() {
  test(
    'protected outer COW preserves independently unlocked hidden volume',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'cvt_audit_hidden_',
      );
      addTearDown(() async {
        if (await directory.exists()) await directory.delete(recursive: true);
      });
      final outerBytes = Uint8List.fromList(<int>[1, 2, 3]);
      final hiddenBytes = Uint8List.fromList(<int>[9, 8, 7]);
      final container = File(
        '${directory.path}${Platform.pathSeparator}hidden.hc',
      );
      final service = ToolboxVeraCryptService();
      await service.createContainerFile(
        request: ToolboxVeraCryptCreateFileRequest(
          destinationPath: container.absolute.path,
          totalSize: 32 * 1024 * 1024,
          credential: createAutoDisposedNativeTestCredential('audit-outer'),
          files: <ToolboxVeraCryptCreateFileSource>[
            await source(directory, 'outer.bin', 'decoy.txt', outerBytes),
          ],
          format: ToolboxVeraCryptCreateFormat.full,
          pim: 1,
          hiddenVolume: ToolboxVeraCryptHiddenVolumeCreateRequest(
            size: 8 * 1024 * 1024,
            credential: createAutoDisposedNativeTestCredential('audit-hidden'),
            files: <ToolboxVeraCryptCreateFileSource>[
              await source(directory, 'hidden.bin', 'secret.txt', hiddenBytes),
            ],
            pim: 1,
          ),
        ),
      );

      await _verifyHiddenContents(service, container, hiddenBytes);
      final beforeWrongProtection = sha256.convert(
        await container.readAsBytes(),
      );
      await expectLater(
        service.openWritableSessionForTesting(
          file: container,
          credential: createAutoDisposedNativeTestCredential('audit-outer'),
          pim: 1,
          hiddenProtection: VeraCryptHiddenProtection(
            credential: createAutoDisposedNativeTestCredential('wrong-hidden'),
            pim: 1,
          ),
        ),
        throwsA(isA<VeraCryptHiddenProtectionException>()),
      );
      expect(
        sha256.convert(await container.readAsBytes()),
        beforeWrongProtection,
      );
      final replacement = Uint8List(24 * 1024 * 1024)
        ..fillRange(0, 24 * 1024 * 1024, 0xa5);
      final outer = await unlock(
        service,
        container,
        createAutoDisposedNativeTestCredential('audit-outer'),
        ToolboxVeraCryptVolumeTarget.normal,
        writable: true,
      );
      try {
        final volume = await outer.openFat32Volume();
        final root = await volume.listDirectory(dirCluster: volume.rootCluster);
        final entry = root.entries.singleWhere(
          (e) => e.displayName == 'decoy.txt',
        );
        await expectLater(
          volume.replaceFileContents(
            entry: entry,
            newSize: replacement.length,
            expectedSha256: sha256.convert(replacement).toString(),
            readChunk: (offset, length) async => Uint8List.fromList(
              replacement.sublist(offset, offset + length),
            ),
          ),
          throwsA(
            isA<ToolboxVeraCryptFat32Exception>().having(
              (e) => e.code,
              'code',
              ToolboxVeraCryptFat32ErrorCode.commitIndeterminate,
            ),
          ),
        );
      } finally {
        await outer.close();
      }
      await _verifyHiddenContents(service, container, hiddenBytes);
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );
}
