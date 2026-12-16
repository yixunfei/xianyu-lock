import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/password_vault/infrastructure/password_vault_v1_store.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_file_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_file_handle.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart' show MethodChannel;
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

import '../test/support/native_credential_test_support.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  _registerWindowsSecureFileHandleV1BindsNativeIdentities();

  _registerWindowsNativeWorkerKeepsThePlatformChannelResponsiveDuringSHA();

  _registerWindowsTrustedTraversalRejectsAnIntermediateSymlink();

  _registerPasswordVaultCreationPersistsThroughNativeHandle();
}

void _registerPasswordVaultCreationPersistsThroughNativeHandle() {
  testWidgets(
    'Password Vault creation persists and reopens through the native handle',
    (tester) async {
      expect(Platform.isWindows, isTrue);
      final support = await getApplicationSupportDirectory();
      final nonce = '${pid}_${DateTime.now().microsecondsSinceEpoch}';
      final directory = Directory(
        path.join(
          support.path,
          'cipher_vault',
          'password_vaults',
          'cvt_windows_vault_creation_it_$nonce',
        ),
      );
      await directory.create(recursive: true);
      addTearDown(() async {
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });

      final credential = createAutoDisposedNativeTestCredential(
        'Windows-native-creation-regression-2026!',
      );
      final store = PasswordVaultV1Store(
        applicationSupportDirectory: () async => directory,
        fileStore: ToolboxPasswordVaultFileStore(maxBytes: 16 * 1024 * 1024),
        catalogStore: ToolboxPasswordVaultCatalogStore(
          directoryProvider: () async => directory,
        ),
      );
      final created = ToolboxPasswordVaultV1.create(
        primaryCredential: credential,
        kdf: const PasswordVaultV1KdfParameters(
          memoryKib: 32,
          iterations: 1,
          parallelism: 1,
        ),
      );
      PasswordVaultV1OpenResult? reopened;
      Uint8List? encryptedContainer;
      Uint8List? loadedContainer;
      try {
        encryptedContainer = created.session.serializeEncryptedContainer();
        final persisted = await store.create(
          displayName: 'Windows native creation regression',
          passwordHint: 'native regression',
          encryptedContainer: encryptedContainer,
        );
        final loaded = await store.read(persisted.entry);
        loadedContainer = loaded.bytes;
        reopened = ToolboxPasswordVaultV1.unlock(
          encryptedContainer: loadedContainer,
          credential: credential,
        );

        expect(loaded.version.matches(persisted.version), isTrue);
        expect(reopened.view, PasswordVaultV1View.primary);
        expect(reopened.session.records(), isEmpty);
      } finally {
        reopened?.session.dispose();
        created.session.dispose();
        encryptedContainer?.fillRange(0, encryptedContainer.length, 0);
        loadedContainer?.fillRange(0, loadedContainer.length, 0);
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}

void _registerWindowsSecureFileHandleV1BindsNativeIdentities() {
  testWidgets('Windows secure file-handle v1 binds native identities', (
    tester,
  ) async {
    expect(Platform.isWindows, isTrue);
    const provider = ToolboxPlatformSecureFileHandleProvider();
    expect(await provider.support(), ToolboxSecureFileHandleSupport.supported);

    final support = await getApplicationSupportDirectory();
    final nonce = '${pid}_${DateTime.now().microsecondsSinceEpoch}';
    final directory = Directory(
      path.join(
        support.path,
        'cipher_vault',
        'password_vaults',
        'cvt_windows_secure_handle_it_$nonce',
      ),
    );
    await directory.create(recursive: true);
    addTearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });

    final pending = File(path.join(directory.path, 'source.pending'));
    final conflict = File(path.join(directory.path, 'occupied.vspvault'));
    final target = File(path.join(directory.path, 'target.vspvault'));
    final recovery = File(path.join(directory.path, 'source.recovery'));
    final empty = File(path.join(directory.path, 'empty.failed'));
    final bytes = Uint8List(96 * 1024);
    for (var index = 0; index < bytes.length; index += 1) {
      bytes[index] = (index * 31 + 17) & 0xff;
    }
    final expectedDigest = sha256.convert(bytes).toString();

    final writer = await provider.createExclusive(
      absolutePath: pending.path,
      maximumBytes: bytes.length,
    );
    addTearDown(() => provider.releaseFinalized(writer));
    await writer.write(bytes, end: 64 * 1024);
    await writer.write(bytes, start: 64 * 1024);
    await writer.finalize(expectedLength: bytes.length);

    await _expectFinalizedNoReplaceRename(
      provider: provider,
      writer: writer,
      pending: pending,
      conflict: conflict,
      target: target,
      bytes: bytes,
    );
    await _expectCapturedMoveAndUnlink(
      provider: provider,
      target: target,
      recovery: recovery,
      empty: empty,
      conflict: conflict,
      bytes: bytes,
      expectedDigest: expectedDigest,
    );
    bytes.fillRange(0, bytes.length, 0);
  });
}

Future<void> _expectFinalizedNoReplaceRename({
  required ToolboxSecureFileHandleProvider provider,
  required ToolboxSecureFileHandleWriter writer,
  required File pending,
  required File conflict,
  required File target,
  required Uint8List bytes,
}) async {
  await conflict.writeAsBytes(const <int>[1], flush: true);
  await expectLater(
    provider.renameFinalizedNoReplace(
      writer: writer,
      targetAbsolutePath: conflict.path,
    ),
    throwsA(
      isA<ToolboxSecureFileHandleException>().having(
        (error) => error.code,
        'code',
        ToolboxSecureFileHandleError.conflict,
      ),
    ),
  );
  expect(await pending.exists(), isTrue);
  expect(await conflict.readAsBytes(), const <int>[1]);
  final rename = await provider.renameFinalizedNoReplace(
    writer: writer,
    targetAbsolutePath: target.path,
  );
  expect(rename, ToolboxSecureFileRenameOutcome.renamedDurable);
  expect(await pending.exists(), isFalse);
  expect(await target.readAsBytes(), bytes);
}

Future<void> _expectCapturedMoveAndUnlink({
  required ToolboxSecureFileHandleProvider provider,
  required File target,
  required File recovery,
  required File empty,
  required File conflict,
  required Uint8List bytes,
  required String expectedDigest,
}) async {
  final targetCapture = await provider.captureExisting(
    absolutePath: target.path,
    expectedLength: bytes.length,
    expectedSha256Hex: expectedDigest,
  );
  expect(
    await provider.renameCapturedNoReplace(
      capture: targetCapture,
      targetAbsolutePath: recovery.path,
    ),
    ToolboxSecureFileRenameOutcome.renamedDurable,
  );
  expect(await target.exists(), isFalse);
  expect(await recovery.readAsBytes(), bytes);
  final recoveryCapture = await provider.captureExisting(
    absolutePath: recovery.path,
    expectedLength: bytes.length,
    expectedSha256Hex: expectedDigest,
  );
  expect(
    await provider.unlinkCaptured(capture: recoveryCapture),
    ToolboxSecureFileUnlinkOutcome.unlinkedDurable,
  );
  expect(await recovery.exists(), isFalse);
  await empty.create(exclusive: true);
  final emptyCapture = await provider.captureExistingMetadata(
    absolutePath: empty.path,
    expectedLength: 0,
  );
  expect(
    await provider.unlinkCaptured(capture: emptyCapture),
    ToolboxSecureFileUnlinkOutcome.unlinkedDurable,
  );
  expect(await empty.exists(), isFalse);
  final conflictCapture = await provider.captureExistingMetadata(
    absolutePath: conflict.path,
    expectedLength: 1,
  );
  expect(
    await provider.unlinkCaptured(capture: conflictCapture),
    ToolboxSecureFileUnlinkOutcome.unlinkedDurable,
  );
  expect(await conflict.exists(), isFalse);
}

void _registerWindowsNativeWorkerKeepsThePlatformChannelResponsiveDuringSHA() {
  testWidgets(
    'Windows native worker keeps the platform channel responsive during SHA',
    (tester) async {
      expect(Platform.isWindows, isTrue);
      const provider = ToolboxPlatformSecureFileHandleProvider();
      expect(
        await provider.support(),
        ToolboxSecureFileHandleSupport.supported,
      );

      final support = await getApplicationSupportDirectory();
      final nonce = '${pid}_${DateTime.now().microsecondsSinceEpoch}';
      final directory = Directory(
        path.join(
          support.path,
          'cipher_vault',
          'password_vaults',
          'cvt_windows_secure_worker_it_$nonce',
        ),
      );
      await directory.create(recursive: true);
      addTearDown(() async {
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });

      final bytes = Uint8List(
        ToolboxPlatformSecureFileHandleProvider.maximumFileBytes,
      );
      for (var index = 0; index < bytes.length; index += 1) {
        bytes[index] = (index * 13 + 29) & 0xff;
      }
      final expectedDigest = sha256.convert(bytes).toString();
      final files = List<File>.generate(
        4,
        (index) => File(path.join(directory.path, 'source_$index.vspvault')),
        growable: false,
      );
      try {
        for (final file in files) {
          await file.writeAsBytes(bytes, flush: true);
        }
      } finally {
        bytes.fillRange(0, bytes.length, 0);
      }

      final captures = <ToolboxSecureFileCapture>[];
      final captureBatch = Future.wait<ToolboxSecureFileCapture>(
        files.map(
          (file) => provider
              .captureExisting(
                absolutePath: file.path,
                expectedLength:
                    ToolboxPlatformSecureFileHandleProvider.maximumFileBytes,
                expectedSha256Hex: expectedDigest,
              )
              .then((capture) {
                captures.add(capture);
                return capture;
              }),
        ),
      );
      await Future<void>.delayed(Duration.zero);
      const probe = MethodChannel(
        'app.vocabulary.cipher_vault_toolbox/worker_probe',
      );
      try {
        final first = await Future.any<String>(<Future<String>>[
          probe
              .invokeMethod<void>('ping')
              .then((_) => 'platform', onError: (Object _) => 'platform'),
          captureBatch.then((_) => 'native'),
        ]);
        await captureBatch;
        expect(first, 'platform');
      } finally {
        for (final capture in captures) {
          await provider.releaseCaptured(capture);
        }
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}

void _registerWindowsTrustedTraversalRejectsAnIntermediateSymlink() {
  testWidgets('Windows trusted traversal rejects an intermediate symlink', (
    tester,
  ) async {
    expect(Platform.isWindows, isTrue);
    const provider = ToolboxPlatformSecureFileHandleProvider();
    final support = await getApplicationSupportDirectory();
    final nonce = '${pid}_${DateTime.now().microsecondsSinceEpoch}';
    final root = Directory(
      path.join(
        support.path,
        'cipher_vault',
        'password_vaults',
        'cvt_windows_secure_link_it_$nonce',
      ),
    );
    final victim = Directory(path.join(root.path, 'victim'));
    final link = Link(path.join(root.path, 'linked'));
    await victim.create(recursive: true);
    addTearDown(() async {
      if (await link.exists()) {
        await link.delete();
      }
      if (await root.exists()) {
        await root.delete(recursive: true);
      }
    });
    try {
      await link.create(victim.path);
    } on FileSystemException {
      return;
    }

    await expectLater(
      provider.createExclusive(
        absolutePath: path.join(link.path, 'escaped.pending'),
        maximumBytes: 1,
      ),
      throwsA(isA<ToolboxSecureFileHandleException>()),
    );
    expect(
      await File(path.join(victim.path, 'escaped.pending')).exists(),
      isFalse,
    );
  });
}
