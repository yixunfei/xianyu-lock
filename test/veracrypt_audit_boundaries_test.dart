import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/creation/veracrypt_volume_layout.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_crypto.dart';
import 'package:flutter_test/flutter_test.dart';

import 'toolbox_veracrypt_service/support.dart';

void main() {
  test('raw password remains usable when NFC exceeds 128 bytes', () {
    final service = ToolboxVeraCryptService();
    final credential = veraCryptTestCredential('\u0344' * 64);
    final created = service.createContainerBytes(
      credential: credential,
      files: const [],
      pim: 1,
    );
    final opened = service.openSessionFromBytes(
      containerBytes: created.containerBytes,
      credential: credential,
      pim: 1,
    );
    addTearDown(() => opened.session?.close());
    expect(opened.success, isTrue);
  });

  test('concurrent partial-sector writes preserve both changes', () async {
    final service = ToolboxVeraCryptService();
    final credential = veraCryptTestCredential('concurrent-sector');
    final created = service.createContainerBytes(
      credential: credential,
      files: const [],
      pim: 1,
    );
    final session = service
        .openWritableSessionFromBytesForTesting(
          containerBytes: created.containerBytes,
          credential: credential,
          pim: 1,
        )
        .session!;
    addTearDown(session.close);
    await Future.wait([
      session.writeDataAreaBytes(
        offsetInDataArea: 0,
        bytes: Uint8List.fromList([17]),
      ),
      session.writeDataAreaBytes(
        offsetInDataArea: 1,
        bytes: Uint8List.fromList([34]),
      ),
    ]);
    expect(await session.readDataAreaBytes(offsetInDataArea: 0, length: 2), [
      17,
      34,
    ]);
  });

  test('case-folded duplicate creation names are rejected before IO', () {
    ToolboxVeraCryptCreateFileSource source(String name) =>
        ToolboxVeraCryptCreateFileSource(
          path: 'unused',
          name: name,
          size: 1,
          expectedSha256: Uint8List(32),
        );
    expect(
      () => const VeraCryptVolumeLayoutPlanner().plan(
        containerSize: 8 * 1024 * 1024,
        files: [source('FOO.TXT'), source('foo.txt')],
      ),
      throwsArgumentError,
    );
  });

  _registerConcurrentFatOpenTest();
  _registerResourceLimitTest();
}

void _registerConcurrentFatOpenTest() {
  test(
    'concurrent first FAT opens share one mutation lock and cache',
    () async {
      final service = ToolboxVeraCryptService();
      final credential = veraCryptTestCredential('concurrent-fat');
      final created = service.createContainerBytes(
        credential: credential,
        files: [
          ToolboxVeraCryptCreateFileInput(
            name: 'A.TXT',
            bytes: Uint8List.fromList([1]),
          ),
        ],
        pim: 1,
      );
      final opened = service.openWritableSessionFromBytesForTesting(
        containerBytes: created.containerBytes,
        credential: credential,
        pim: 1,
      );
      final session = opened.session!;
      addTearDown(session.close);
      final volumes = await Future.wait(
        List.generate(10, (_) => session.openFat32Volume()),
      );
      expect(
        volumes.every((volume) => identical(volume, volumes.first)),
        isTrue,
      );
      await Future.wait([
        volumes[0].createDirectory(
          parentDirectoryCluster: volumes[0].rootCluster,
          name: 'ONE',
        ),
        volumes[1].createDirectory(
          parentDirectoryCluster: volumes[1].rootCluster,
          name: 'TWO',
        ),
      ]);
      final names = (await volumes.first.listDirectory(
        dirCluster: volumes.first.rootCluster,
      )).entries.map((e) => e.displayName);
      expect(names, containsAll(['ONE', 'TWO', 'A.TXT']));
    },
  );
}

void _registerResourceLimitTest() {
  test(
    'incomplete KDF scan reports resource limit instead of wrong password',
    () {
      final service = ToolboxVeraCryptService();
      // At PIM 4 PBKDF2 is available, but Argon2id needs 160 MiB (cap 128).
      const pim = 4;
      final correct = veraCryptTestCredential('correct');
      final header = service.buildSyntheticAesXtsHeaderForTesting(
        credential: correct,
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        pim: pim,
      );
      expect(
        service
            .attemptHeaderUnlockBytes(
              headerBytes: header,
              credential: correct,
              pim: pim,
            )
            .status,
        ToolboxVeraCryptHeaderUnlockStatus.success,
      );
      final result = service.attemptHeaderUnlockBytes(
        headerBytes: header,
        credential: veraCryptTestCredential('wrong'),
        pim: pim,
      );
      expect(result.status, ToolboxVeraCryptHeaderUnlockStatus.resourceLimited);
    },
  );
}
