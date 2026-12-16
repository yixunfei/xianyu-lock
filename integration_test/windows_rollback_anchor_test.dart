import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/persistence/secure_checkpoint_store.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

const MethodChannel _anchorChannel = MethodChannel(
  'app.vocabulary.cipher_vault_toolbox/password_vault_rollback_anchor',
);
late final _CountSlotSnapshot _countSlotSnapshot;

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  setUpAll(() async {
    _countSlotSnapshot = await _CountSlotSnapshot.capture();
  });

  tearDownAll(() => _countSlotSnapshot.restore());

  _registerWindowsDPAPIAnchorEnforcesBoundedExactCASPersistence();

  _registerWindowsDPAPIStoresSecureCommunicationCheckpointJournals();

  _registerWindowsRustOwnsTheNativeCheckpointOperation();

  _registerWindowsDPAPIWorkerLeavesTheFlutterPlatformThreadResponsive();

  _registerWindowsDPAPISlotsFailClosedOnReplayAndCorruption();

  _registerWindowsDPAPIAnchorRejectsAReparsePointSlotLeaf();

  _registerWindowsDPAPIAnchorRejectsAReparsePointPendingLeaf();
}

void _registerWindowsRustOwnsTheNativeCheckpointOperation() {
  testWidgets(
    'Windows Rust core owns the native checkpoint operation capability',
    (tester) async {
      expect(Platform.isWindows, isTrue);
      final nonce = '${pid}_${DateTime.now().microsecondsSinceEpoch}';
      final storageKey = _storageKey('rust-operation:$nonce');
      addTearDown(() => _cleanupKeys(<String>[storageKey]));

      final result = await _anchorChannel.invokeMethod<String>(
        'probeRustOperationBinding',
        <String, Object>{'storageKey': storageKey},
      );
      expect(result, 'operation_bound');
      final stored = await _read(storageKey);
      try {
        expect(stored, isNotNull);
        expect(
          stored,
          hasLength(SecureCommunicationCheckpointStore.journalBytes),
        );
        expect(stored!.sublist(0, 8), ascii.encode('CVTCPJ01'));
        expect(stored[8], 0);
        expect(ByteData.sublistView(stored).getUint64(24, Endian.big), 1);
        expect(stored.sublist(64, 112), everyElement(0));
      } finally {
        stored?.fillRange(0, stored.length, 0);
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}

void _registerWindowsDPAPIStoresSecureCommunicationCheckpointJournals() {
  testWidgets(
    'Windows DPAPI stores exact secure-communication checkpoint journals',
    (tester) async {
      expect(Platform.isWindows, isTrue);
      final nonce = '${pid}_${DateTime.now().microsecondsSinceEpoch}';
      final storageKey = _storageKey('secure-communication:$nonce');
      addTearDown(() => _cleanupKeys(<String>[storageKey]));
      final store = SecureCommunicationCheckpointStore(
        storageKeyHex: storageKey,
      );
      final initial = _checkpointJournal(
        committedGeneration: 0,
        committedFill: 0x21,
      );
      final staged = _checkpointJournal(
        committedGeneration: 0,
        committedFill: 0x21,
        pendingGeneration: 1,
        pendingFill: 0x42,
      );
      final promoted = _checkpointJournal(
        committedGeneration: 1,
        committedFill: 0x42,
      );
      try {
        expect(
          await store.compareAndWrite(expected: null, replacement: initial),
          SecureCommunicationCheckpointWriteStatus.written,
        );
        expect(
          await store.compareAndWrite(expected: initial, replacement: staged),
          SecureCommunicationCheckpointWriteStatus.written,
        );
        expect(
          await store.compareAndWrite(expected: staged, replacement: promoted),
          SecureCommunicationCheckpointWriteStatus.written,
        );
        final read = await store.read();
        try {
          expect(read.status, SecureCommunicationCheckpointReadStatus.found);
          expect(read.bytes, orderedEquals(promoted));
        } finally {
          read.wipe();
        }
      } finally {
        initial.fillRange(0, initial.length, 0);
        staged.fillRange(0, staged.length, 0);
        promoted.fillRange(0, promoted.length, 0);
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}

void _registerWindowsDPAPIAnchorEnforcesBoundedExactCASPersistence() {
  testWidgets('Windows DPAPI anchor enforces bounded exact CAS persistence', (
    tester,
  ) async {
    expect(Platform.isWindows, isTrue);
    final nonce = '${pid}_${DateTime.now().microsecondsSinceEpoch}';
    final passwordVaultKey = _storageKey('password-vault:$nonce');
    final authenticatorKey = _storageKey('authenticator:$nonce');
    final keys = <String>[passwordVaultKey, authenticatorKey];
    addTearDown(() => _cleanupKeys(keys));

    final first = _payload('CVTAR001', 1, 0x31);
    final second = _payload('CVTAR001', 2, 0x57);
    final auth = _payload('CVTAA001', 1, 0x83);
    try {
      expect(await _read(passwordVaultKey), isNull);
      expect(
        await _compareAndWrite(
          storageKey: passwordVaultKey,
          expected: null,
          value: first,
        ),
        'written',
      );
      expect(await _read(passwordVaultKey), orderedEquals(first));

      expect(
        await _compareAndWrite(
          storageKey: passwordVaultKey,
          expected: second,
          value: second,
        ),
        'conflict',
      );
      expect(await _read(passwordVaultKey), orderedEquals(first));
      expect(
        await _compareAndWrite(
          storageKey: passwordVaultKey,
          expected: first,
          value: second,
        ),
        'written',
      );
      expect(await _read(passwordVaultKey), orderedEquals(second));

      expect(await _read(authenticatorKey), isNull);
      expect(
        await _compareAndWrite(
          storageKey: authenticatorKey,
          expected: null,
          value: auth,
        ),
        'written',
      );
      expect(await _read(authenticatorKey), orderedEquals(auth));
      expect(await _read(passwordVaultKey), orderedEquals(second));

      final root = await _anchorRoot();
      final vaultSlot = File(
        path.join(root.path, '$passwordVaultKey.anchor.1'),
      );
      final authSlot = File(path.join(root.path, '$authenticatorKey.anchor.0'));
      final vaultCiphertext = await vaultSlot.readAsBytes();
      final authCiphertext = await authSlot.readAsBytes();
      try {
        expect(_containsSubsequence(vaultCiphertext, first), isFalse);
        expect(vaultCiphertext.length, inInclusiveRange(1, 4096));
        await authSlot.writeAsBytes(vaultCiphertext, flush: true);
        await expectLater(
          _read(authenticatorKey),
          throwsA(
            isA<PlatformException>().having(
              (error) => error.code,
              'code',
              'secure_storage_unavailable',
            ),
          ),
        );
        await authSlot.writeAsBytes(authCiphertext, flush: true);
        expect(await _read(authenticatorKey), orderedEquals(auth));
      } finally {
        vaultCiphertext.fillRange(0, vaultCiphertext.length, 0);
        authCiphertext.fillRange(0, authCiphertext.length, 0);
      }
    } finally {
      first.fillRange(0, first.length, 0);
      second.fillRange(0, second.length, 0);
      auth.fillRange(0, auth.length, 0);
    }
  });
}

void _registerWindowsDPAPIWorkerLeavesTheFlutterPlatformThreadResponsive() {
  testWidgets(
    'Windows DPAPI worker leaves the Flutter platform thread responsive',
    (tester) async {
      expect(Platform.isWindows, isTrue);
      final nonce = '${pid}_${DateTime.now().microsecondsSinceEpoch}';
      final keys = List<String>.generate(
        6,
        (index) => _storageKey('worker:$nonce:$index'),
        growable: false,
      );
      addTearDown(() => _cleanupKeys(keys));
      final payloads = List<Uint8List>.generate(
        keys.length,
        (index) => _payload('CVTAR001', index + 1, 0x21 + index),
        growable: false,
      );
      try {
        final writes = Future.wait<String>(
          List<Future<String>>.generate(
            keys.length,
            (index) => _compareAndWrite(
              storageKey: keys[index],
              expected: null,
              value: payloads[index],
            ),
            growable: false,
          ),
        );
        await Future<void>.delayed(Duration.zero);
        const probe = MethodChannel(
          'app.vocabulary.cipher_vault_toolbox/rollback_worker_probe',
        );
        final firstCompletion = await Future.any<String>(<Future<String>>[
          probe
              .invokeMethod<void>('ping')
              .then((_) => 'platform', onError: (Object _) => 'platform'),
          writes.then((_) => 'native', onError: (Object _) => 'native'),
        ]);
        expect(firstCompletion, 'platform');
        expect(await writes, everyElement('written'));
      } finally {
        for (final payload in payloads) {
          payload.fillRange(0, payload.length, 0);
        }
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}

void _registerWindowsDPAPISlotsFailClosedOnReplayAndCorruption() {
  testWidgets('Windows DPAPI slots fail closed on replay and corruption', (
    tester,
  ) async {
    expect(Platform.isWindows, isTrue);
    final nonce = '${pid}_${DateTime.now().microsecondsSinceEpoch}';
    final storageKey = _storageKey('fault:$nonce');
    addTearDown(() => _cleanupKeys(<String>[storageKey]));
    final first = _payload('CVTAR001', 1, 0x12);
    final second = _payload('CVTAR001', 2, 0x34);
    final third = _payload('CVTAR001', 3, 0x56);
    try {
      expect(
        await _compareAndWrite(
          storageKey: storageKey,
          expected: null,
          value: first,
        ),
        'written',
      );
      final root = await _anchorRoot();
      final slotOne = File(path.join(root.path, '$storageKey.anchor.1'));
      final initialMarker = await slotOne.readAsBytes();
      try {
        expect(
          await _compareAndWrite(
            storageKey: storageKey,
            expected: first,
            value: second,
          ),
          'written',
        );
        expect(
          await _compareAndWrite(
            storageKey: storageKey,
            expected: second,
            value: third,
          ),
          'written',
        );
        await slotOne.writeAsBytes(initialMarker, flush: true);
        await expectLater(_read(storageKey), throwsA(isA<PlatformException>()));
        await slotOne.writeAsBytes(const <int>[0x43, 0x56, 0x54], flush: true);
        await expectLater(_read(storageKey), throwsA(isA<PlatformException>()));
      } finally {
        initialMarker.fillRange(0, initialMarker.length, 0);
      }
    } finally {
      first.fillRange(0, first.length, 0);
      second.fillRange(0, second.length, 0);
      third.fillRange(0, third.length, 0);
    }
  });
}

void _registerWindowsDPAPIAnchorRejectsAReparsePointSlotLeaf() {
  testWidgets('Windows DPAPI anchor rejects a reparse-point slot leaf', (
    tester,
  ) async {
    expect(Platform.isWindows, isTrue);
    final nonce = '${pid}_${DateTime.now().microsecondsSinceEpoch}';
    final storageKey = _storageKey('reparse:$nonce');
    final root = await _anchorRoot();
    final victim = File(path.join(root.path, 'reparse_victim_$nonce.bin'));
    final link = Link(path.join(root.path, '$storageKey.anchor.0'));
    addTearDown(() async {
      if (await link.exists()) {
        await link.delete();
      }
      if (await victim.exists()) {
        await victim.delete();
      }
      await _cleanupKeys(<String>[storageKey]);
    });
    await victim.writeAsBytes(const <int>[0x6a, 0x19], flush: true);
    try {
      await link.create(victim.path);
    } on FileSystemException {
      return;
    }
    await expectLater(_read(storageKey), throwsA(isA<PlatformException>()));
    expect(await victim.readAsBytes(), const <int>[0x6a, 0x19]);
  });
}

void _registerWindowsDPAPIAnchorRejectsAReparsePointPendingLeaf() {
  testWidgets('Windows DPAPI anchor rejects a reparse-point pending leaf', (
    tester,
  ) async {
    expect(Platform.isWindows, isTrue);
    final nonce = '${pid}_${DateTime.now().microsecondsSinceEpoch}';
    final storageKey = _storageKey('pending-reparse:$nonce');
    final root = await _anchorRoot();
    final victim = File(
      path.join(root.path, 'pending_reparse_victim_$nonce.bin'),
    );
    final link = Link(path.join(root.path, '$storageKey.anchor.1.pending'));
    addTearDown(() async {
      if (await link.exists()) {
        await link.delete();
      }
      if (await victim.exists()) {
        await victim.delete();
      }
      await _cleanupKeys(<String>[storageKey]);
    });
    await victim.writeAsBytes(const <int>[0x47, 0x2d, 0x91], flush: true);
    try {
      await link.create(victim.path);
    } on FileSystemException {
      return;
    }
    final payload = _payload('CVTAR001', 1, 0x67);
    try {
      await expectLater(
        _compareAndWrite(
          storageKey: storageKey,
          expected: null,
          value: payload,
        ),
        throwsA(isA<PlatformException>()),
      );
      expect(await victim.readAsBytes(), const <int>[0x47, 0x2d, 0x91]);
    } finally {
      payload.fillRange(0, payload.length, 0);
    }
  });
}

Future<Uint8List?> _read(String storageKey) async {
  final bytes = await _anchorChannel.invokeMethod<Uint8List>(
    'read',
    <String, Object>{'storageKey': storageKey},
  );
  return bytes == null ? null : Uint8List.fromList(bytes);
}

Future<String> _compareAndWrite({
  required String storageKey,
  required Uint8List? expected,
  required Uint8List value,
}) async {
  final result = await _anchorChannel.invokeMethod<String>(
    'compareAndWrite',
    <String, Object?>{
      'storageKey': storageKey,
      'expectedPresent': expected != null,
      'expectedBytes': expected,
      'valueBytes': value,
    },
  );
  return result!;
}

String _storageKey(String value) {
  return sha256
      .convert(utf8.encode('CVT/Windows/anchor-it/v1:$value'))
      .toString();
}

bool _containsSubsequence(List<int> haystack, List<int> needle) {
  if (needle.isEmpty || needle.length > haystack.length) {
    return false;
  }
  for (var start = 0; start <= haystack.length - needle.length; start += 1) {
    var matches = true;
    for (var index = 0; index < needle.length; index += 1) {
      if (haystack[start + index] != needle[index]) {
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

Uint8List _payload(String magic, int revision, int fill) {
  final result = Uint8List(136);
  result.setRange(0, 8, ascii.encode(magic));
  final data = ByteData.sublistView(result);
  data.setUint64(8, revision, Endian.big);
  for (var index = 16; index < result.length; index += 1) {
    result[index] = (fill + index * 17) & 0xff;
  }
  return result;
}

Uint8List _checkpointJournal({
  required int committedGeneration,
  required int committedFill,
  int? pendingGeneration,
  int? pendingFill,
}) {
  if ((pendingGeneration == null) != (pendingFill == null)) {
    throw ArgumentError('Pending generation and digest must be paired.');
  }
  final result = Uint8List(SecureCommunicationCheckpointStore.journalBytes);
  result.setRange(0, 8, ascii.encode('CVTCPJ01'));
  result[8] = pendingGeneration == null ? 0 : 1;
  _writeCheckpointReceipt(
    result,
    offset: 16,
    generation: committedGeneration,
    fill: committedFill,
  );
  if (pendingGeneration != null) {
    _writeCheckpointReceipt(
      result,
      offset: 64,
      generation: pendingGeneration,
      fill: pendingFill!,
    );
  }
  return result;
}

void _writeCheckpointReceipt(
  Uint8List output, {
  required int offset,
  required int generation,
  required int fill,
}) {
  output.setRange(offset, offset + 8, ascii.encode('CVTDPA01'));
  ByteData.sublistView(output).setUint64(offset + 8, generation, Endian.big);
  for (var index = offset + 16; index < offset + 48; index += 1) {
    output[index] = (fill + index * 13) & 0xff;
  }
}

Future<Directory> _anchorRoot() async {
  final root = await _expectedAnchorRoot();
  if (!await root.exists()) {
    final bootstrapKey = _storageKey(
      'bootstrap:${pid}_${DateTime.now().microsecondsSinceEpoch}',
    );
    final payload = _payload('CVTAR001', 1, 0x41);
    try {
      await _compareAndWrite(
        storageKey: bootstrapKey,
        expected: null,
        value: payload,
      );
    } finally {
      payload.fillRange(0, payload.length, 0);
      await _cleanupKeys(<String>[bootstrapKey], rootOverride: root);
    }
  }
  return root;
}

Future<Directory> _expectedAnchorRoot() async {
  final roaming = Platform.environment['APPDATA'];
  final local = Platform.environment['LOCALAPPDATA'];
  if (roaming == null || local == null) {
    throw StateError('Windows AppData paths are unavailable.');
  }
  final support = await getApplicationSupportDirectory();
  final relative = path.relative(support.path, from: roaming);
  if (path.isAbsolute(relative) ||
      relative == '..' ||
      relative.startsWith('..${path.separator}')) {
    throw StateError('Application support is outside the roaming profile.');
  }
  return Directory(path.join(local, relative, 'rollback_anchors_v1'));
}

Future<void> _cleanupKeys(
  Iterable<String> storageKeys, {
  Directory? rootOverride,
}) async {
  final root = rootOverride ?? await _anchorRoot();
  for (final storageKey in storageKeys) {
    for (var slot = 0; slot < 2; slot += 1) {
      final file = File(path.join(root.path, '$storageKey.anchor.$slot'));
      if (await file.exists()) {
        await file.delete();
      }
    }
  }
}

final class _CountSlotSnapshot {
  _CountSlotSnapshot(this.root, this.slots);

  final Directory root;
  final List<Uint8List?> slots;

  static Future<_CountSlotSnapshot> capture() async {
    final root = await _expectedAnchorRoot();
    final slots = <Uint8List?>[];
    for (var slot = 0; slot < 2; slot += 1) {
      final file = File(path.join(root.path, 'anchor_count_v1.meta.$slot'));
      slots.add(
        await file.exists()
            ? Uint8List.fromList(await file.readAsBytes())
            : null,
      );
    }
    return _CountSlotSnapshot(root, slots);
  }

  Future<void> restore() async {
    if (!await root.exists()) {
      await root.create(recursive: true);
    }
    for (var slot = 0; slot < slots.length; slot += 1) {
      final file = File(path.join(root.path, 'anchor_count_v1.meta.$slot'));
      final original = slots[slot];
      try {
        if (original == null) {
          if (await file.exists()) {
            await file.delete();
          }
        } else {
          await file.writeAsBytes(original, flush: true);
        }
      } finally {
        original?.fillRange(0, original.length, 0);
      }
    }
  }
}
