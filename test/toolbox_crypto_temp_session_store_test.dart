import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_temp_session_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

late Directory fixture;

void main() {
  group('ToolboxCryptoTempSessionStore', () {
    setUp(() async {
      fixture = await Directory.systemTemp.createTemp(
        'cipher_vault_temp_session_',
      );
    });

    tearDown(() async {
      final type = await FileSystemEntity.type(
        fixture.path,
        followLinks: false,
      );
      if (type == FileSystemEntityType.directory) {
        await fixture.delete(recursive: true);
      } else if (type == FileSystemEntityType.file ||
          type == FileSystemEntityType.link) {
        await File(fixture.path).delete();
      }
    });

    test(
      'opening a second session preserves an initializing empty lease',
      () async {
        const store = ToolboxCryptoTempSessionStore();
        final first = await store.open(
          fixture,
          beforeLeaseOpenForTesting: (lease) async {
            final second = await store.open(fixture);
            await second.dispose();
            expect(await lease.exists(), isTrue);
          },
        );
        await first.dispose();
      },
    );

    _registerUsesOpaqueNamesAndDeletesOnlyOwnedFiles();

    _registerNeverFollowsAnOwnedPathSymlinkDuringCleanup();

    _registerLeaseCreateToOpenSymlinkRaceFailsWithoutTouchingVictim();

    _registerCleansACrashedUnlockedSessionBeforeCreatingANewOne();

    _registerKeepsALiveLockedSessionOwnedByAnotherLease();

    _registerFailsClosedWhenTheDedicatedRootIsNotADirectory();
  });
}

void _registerUsesOpaqueNamesAndDeletesOnlyOwnedFiles() {
  test('uses opaque names and deletes only owned files', () async {
    final lease = await const ToolboxCryptoTempSessionStore().open(fixture);
    addTearDown(() => lease.dispose());
    final targetPath = await lease.newOpaqueTarget();
    expect(
      path.basename(lease.directory.path),
      matches(RegExp(r'^[0-9a-f]{32}$')),
    );
    expect(path.basename(targetPath), matches(RegExp(r'^[0-9a-f]{32}\.blob$')));
    expect(targetPath, isNot(contains('secret-name')));

    final owned = File(targetPath);
    final outside = File(path.join(fixture.path, 'outside.bin'));
    await owned.writeAsBytes(<int>[1, 2, 3], flush: true);
    await outside.writeAsBytes(<int>[4, 5, 6], flush: true);
    await lease.deleteOwnedFile(owned.path);
    await lease.deleteOwnedFile(outside.path);
    expect(await owned.exists(), isFalse);
    expect(await outside.exists(), isTrue);
  });
}

void _registerNeverFollowsAnOwnedPathSymlinkDuringCleanup() {
  test('never follows an owned-path symlink during cleanup', () async {
    final lease = await const ToolboxCryptoTempSessionStore().open(fixture);
    addTearDown(() => lease.dispose());
    final victim = File(path.join(fixture.path, 'victim.bin'));
    final original = List<int>.generate(96 * 1024, (index) => index & 0xff);
    await victim.writeAsBytes(original, flush: true);
    final linkPath = await lease.newOpaqueTarget();
    final link = Link(linkPath);
    try {
      await link.create(victim.path);
    } on FileSystemException {
      // Symlink creation can be disabled by the Windows host policy. The
      // production no-follow check remains covered on capable hosts.
      return;
    }

    await lease.deleteOwnedFile(link.path);

    expect(
      await FileSystemEntity.type(link.path, followLinks: false),
      FileSystemEntityType.notFound,
    );
    expect(await victim.readAsBytes(), original);
  });
}

void _registerLeaseCreateToOpenSymlinkRaceFailsWithoutTouchingVictim() {
  test(
    'lease create-to-open symlink race fails without touching victim',
    () async {
      final victim = File(path.join(fixture.path, 'lease-victim.bin'));
      final original = List<int>.generate(
        96 * 1024,
        (index) => (index * 17) & 0xff,
      );
      await victim.writeAsBytes(original, flush: true);
      String? racedLeasePath;
      var symlinkSupported = true;

      await expectLater(
        const ToolboxCryptoTempSessionStore().open(
          fixture,
          beforeLeaseOpenForTesting: (leaseFile) async {
            racedLeasePath = leaseFile.path;
            await leaseFile.delete();
            try {
              await Link(leaseFile.path).create(victim.path);
            } on FileSystemException {
              symlinkSupported = false;
              rethrow;
            }
          },
        ),
        throwsA(isA<Exception>()),
      );

      if (!symlinkSupported) {
        return;
      }
      expect(racedLeasePath, isNotNull);
      expect(await victim.readAsBytes(), original);
      expect(
        await FileSystemEntity.type(racedLeasePath!, followLinks: false),
        FileSystemEntityType.notFound,
      );
    },
  );
}

void _registerCleansACrashedUnlockedSessionBeforeCreatingANewOne() {
  test('cleans a crashed unlocked session before creating a new one', () async {
    final stale = Directory(
      path.join(fixture.path, '0123456789abcdef0123456789abcdef'),
    );
    await stale.create();
    await File(path.join(stale.path, '.lease')).writeAsBytes(<int>[1]);
    await File(path.join(stale.path, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.blob'))
        .writeAsBytes(List<int>.filled(4096, 0x5a), flush: true);

    final lease = await const ToolboxCryptoTempSessionStore().open(fixture);
    addTearDown(() => lease.dispose());
    expect(await stale.exists(), isFalse);
    expect(await lease.directory.exists(), isTrue);
  });
}

void _registerKeepsALiveLockedSessionOwnedByAnotherLease() {
  test('keeps a live locked session owned by another lease', () async {
    final store = const ToolboxCryptoTempSessionStore();
    final first = await store.open(fixture);
    final firstOutput = File(await first.newOpaqueTarget());
    await firstOutput.writeAsBytes(<int>[7, 8, 9], flush: true);

    final second = await store.open(fixture);
    addTearDown(() => first.dispose());
    addTearDown(() => second.dispose());
    expect(second.directory.path, isNot(first.directory.path));
    expect(await first.directory.exists(), isTrue);
    expect(await firstOutput.readAsBytes(), <int>[7, 8, 9]);
  });
}

void _registerFailsClosedWhenTheDedicatedRootIsNotADirectory() {
  test('fails closed when the dedicated root is not a directory', () async {
    await fixture.delete(recursive: true);
    await File(fixture.path).writeAsBytes(<int>[1], flush: true);

    await expectLater(
      const ToolboxCryptoTempSessionStore().open(fixture),
      throwsA(isA<Exception>()),
    );
  });
}
