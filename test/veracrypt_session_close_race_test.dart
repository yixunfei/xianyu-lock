@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_recovery_verification.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_mutation_journal_models.dart';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/access/veracrypt_container_access.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_crypto.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_service.dart';
import 'package:flutter_test/flutter_test.dart';

import 'toolbox_veracrypt_service/support.dart';

void main() {
  _registerRecoveryLeaseProofTest();
  _registerInFlightReadCloseTest();
  _registerFatMutationCloseTest();
  _registerQueuedWriteFailureTest();
}

void _registerQueuedWriteFailureTest() {
  test(
    'queued data write is rejected after an earlier flush failure',
    () async {
      final service = ToolboxVeraCryptService();
      final credential = veraCryptTestCredential('queued-write-failure');
      final created = service.createContainerBytes(
        credential: credential,
        files: const [],
      );
      final lease = _GatedMemoryLease(created.containerBytes);
      final opened = await service.openWritableSessionFromLease(
        lease: lease,
        credential: credential,
        allowUnprotectedOuterWrites: true,
      );
      final session = opened.session!;
      addTearDown(() async {
        lease.releaseWrite();
        await session.close();
      });
      lease.blockNextWriteAt(session.encryptedAreaStart);
      lease.failNextFlush = true;
      final first = session.writeDataAreaBytes(
        offsetInDataArea: 0,
        bytes: Uint8List.fromList([17]),
      );
      final firstFailure = expectLater(first, throwsStateError);
      await lease.writeStarted.timeout(const Duration(seconds: 5));
      final secondFailure = expectLater(
        session.writeDataAreaBytes(
          offsetInDataArea: 1,
          bytes: Uint8List.fromList([34]),
        ),
        throwsA(
          isA<ToolboxVeraCryptFat32Exception>().having(
            (error) => error.code,
            'code',
            ToolboxVeraCryptFat32ErrorCode.commitIndeterminate,
          ),
        ),
      );
      lease.releaseWrite();
      await Future.wait([firstFailure, secondFailure]);
      expect(lease.writes, 1);
    },
  );
}

void _registerRecoveryLeaseProofTest() {
  test('real recovery proof binds retained lease, record generation and live session', () async {
    final service = ToolboxVeraCryptService();
    final credential = veraCryptTestCredential('recovery proof');
    final content = Uint8List.fromList([1, 2, 3]);
    final created = service.createContainerBytes(
      credential: credential,
      files: [
        ToolboxVeraCryptCreateFileInput(name: 'PROOF.TXT', bytes: content),
      ],
    );
    final lease = _GatedMemoryLease(created.containerBytes);
    final opened = await service.openReadOnlySessionFromLease(
      lease: lease,
      credential: credential,
    );
    final session = opened.session!;
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    final entry = (await volume.listDirectory(dirCluster: volume.rootCluster))
        .entries
        .single;
    final identity = ToolboxVeraCryptContainerIdentity(
      volumeSerial: lease.identity.volumeSerial,
      fileId: lease.identity.fileIndex,
      originalLength: created.containerBytes.length,
      headerFingerprint: crypto.sha256
          .convert(created.containerBytes.sublist(0, 65536))
          .toString(),
    );
    final record = ToolboxVeraCryptMutationJournalEntry(
      operationId: 'abcdefghijklmnopqrstuv',
      generation: 1,
      identity: identity,
      kind: ToolboxVeraCryptMutationKind.create,
      status: ToolboxVeraCryptMutationStatus.committing,
      parentDirectoryCluster: volume.rootCluster,
      oldEntryOffsets: [],
      newEntryOffsets: entry.location!.slotOffsets,
      firstCluster: entry.firstCluster,
      contentLength: content.length,
      contentSha256: crypto.sha256.convert(content).toString(),
      createdMicrosUtc: 1,
      updatedMicrosUtc: 2,
    );
    await expectLater(
      ToolboxVeraCryptReadOnlyVerification.verify(
        session: session,
        lease: _GatedMemoryLease(created.containerBytes),
        identity: identity,
        records: [record],
      ),
      throwsStateError,
    );
    final proof = await ToolboxVeraCryptReadOnlyVerification.verify(
      session: session,
      lease: lease,
      identity: identity,
      records: [record],
    );
    expect(await proof.accepts(record), isTrue);
    expect(await proof.accepts(record.copyWith(generation: 2)), isFalse);
    await session.close();
    expect(await proof.accepts(record), isFalse);
  });
}

void _registerInFlightReadCloseTest() {
  test(
    'session close drains an in-flight read before releasing native keys',
    () async {
      final service = ToolboxVeraCryptService();
      final plaintext = veraCryptTestSyntheticFat32DataArea();
      final container = service.buildSyntheticAesXtsContainerForTesting(
        credential: veraCryptTestCredential('close-race-password'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        plaintextDataArea: plaintext,
      );
      final lease = _GatedMemoryLease(container);
      ToolboxVeraCryptUnlockedSession? session;
      addTearDown(() async {
        lease.releaseRead();
        await session?.close();
        plaintext.fillRange(0, plaintext.length, 0);
        container.fillRange(0, container.length, 0);
        lease.bytes.fillRange(0, lease.bytes.length, 0);
      });
      final opened = await service.openWritableSessionFromLease(
        allowUnprotectedOuterWrites: true,
        lease: lease,
        credential: veraCryptTestCredential('close-race-password'),
      );
      expect(opened.success, isTrue);
      final activeSession = opened.session!;
      session = activeSession;
      lease.blockNextRead();

      final read = activeSession.readDataAreaBytes(
        offsetInDataArea: 0,
        length: 512,
      );
      await lease.readStarted.timeout(const Duration(seconds: 2));
      var closeCompleted = false;
      final firstClose = activeSession.close();
      expect(identical(activeSession.close(), firstClose), isTrue);
      final close = firstClose.then((_) => closeCompleted = true);
      await Future<void>.delayed(Duration.zero);
      expect(closeCompleted, isFalse);
      expect(() => activeSession.sectorSize, throwsStateError);

      lease.releaseRead();
      final bytes = await read.timeout(const Duration(seconds: 5));
      try {
        expect(bytes, orderedEquals(plaintext.sublist(0, 512)));
      } finally {
        bytes.fillRange(0, bytes.length, 0);
      }
      await close.timeout(const Duration(seconds: 5));
      expect(lease.isClosed, isTrue);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _registerFatMutationCloseTest() {
  test('session close drains a FAT mutation across mirrored writes', () async {
    final service = ToolboxVeraCryptService();
    final plaintext = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final replacement = Uint8List.fromList(
      List<int>.generate(
        veraCryptTestFat32BytesPerCluster + 17,
        (index) => (index * 17) & 0xff,
      ),
    );
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('mutation-close-race-password'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: plaintext,
    );
    final lease = _GatedMemoryLease(container);
    ToolboxVeraCryptUnlockedSession? session;
    ToolboxVeraCryptUnlockedSession? reopenedSession;
    Uint8List? persistedContainer;
    addTearDown(() async {
      lease.releaseRead();
      lease.releaseWrite();
      await session?.close();
      await reopenedSession?.close();
      plaintext.fillRange(0, plaintext.length, 0);
      replacement.fillRange(0, replacement.length, 0);
      container.fillRange(0, container.length, 0);
      lease.bytes.fillRange(0, lease.bytes.length, 0);
      persistedContainer?.fillRange(0, persistedContainer.length, 0);
    });

    final opened = await service.openWritableSessionFromLease(
      allowUnprotectedOuterWrites: true,
      lease: lease,
      credential: veraCryptTestCredential('mutation-close-race-password'),
    );
    expect(opened.success, isTrue);
    final activeSession = opened.session!;
    session = activeSession;
    final volume = await activeSession.openFat32Volume();
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final readme = root.entries.singleWhere(
      (entry) => entry.displayName == 'README.TXT',
    );
    final secondFatOffset =
        activeSession.encryptedAreaStart +
        volume.fat0Offset +
        volume.sectorsPerFat * volume.bytesPerSector;
    lease.blockNextWriteAt(secondFatOffset);

    final mutation = volume.replaceFileContents(
      entry: readme,
      newSize: replacement.length,
      readChunk: (offset, length) async => Uint8List.fromList(
        Uint8List.sublistView(replacement, offset, offset + length),
      ),
    );
    await lease.writeStarted.timeout(const Duration(seconds: 5));
    var closeCompleted = false;
    final close = activeSession.close().then((_) => closeCompleted = true);
    await Future<void>.delayed(Duration.zero);
    expect(closeCompleted, isFalse);
    expect(
      () => activeSession.readDataAreaBytes(offsetInDataArea: 0, length: 512),
      throwsStateError,
    );

    lease.releaseWrite();
    final result = await mutation.timeout(const Duration(seconds: 10));
    expect(result.committed, isTrue);
    await close.timeout(const Duration(seconds: 5));
    expect(lease.isClosed, isTrue);

    persistedContainer = Uint8List.fromList(lease.bytes);
    final reopened = service.openSessionFromBytes(
      containerBytes: persistedContainer,
      credential: veraCryptTestCredential('mutation-close-race-password'),
    );
    expect(reopened.success, isTrue);
    reopenedSession = reopened.session!;
    final reopenedVolume = await reopenedSession.openFat32Volume();
    final reopenedRoot = await reopenedVolume.listDirectory(
      dirCluster: reopenedVolume.rootCluster,
    );
    final updated = reopenedRoot.entries.singleWhere(
      (entry) => entry.displayName == 'README.TXT',
    );
    expect((await reopenedVolume.readFile(entry: updated)).bytes, replacement);
    await _expectFatMirrorsEqual(reopenedSession, reopenedVolume);
  }, timeout: const Timeout(Duration(seconds: 60)));
}

Future<void> _expectFatMirrorsEqual(
  ToolboxVeraCryptUnlockedSession session,
  ToolboxVeraCryptFat32Volume volume,
) async {
  final first = await session.readDataAreaBytes(
    offsetInDataArea: volume.fat0Offset,
    length: volume.bytesPerSector,
  );
  final second = await session.readDataAreaBytes(
    offsetInDataArea:
        volume.fat0Offset + volume.sectorsPerFat * volume.bytesPerSector,
    length: volume.bytesPerSector,
  );
  try {
    expect(second, orderedEquals(first));
  } finally {
    first.fillRange(0, first.length, 0);
    second.fillRange(0, second.length, 0);
  }
}

final class _GatedMemoryLease implements VeraCryptContainerAccessLease {
  _GatedMemoryLease(Uint8List source) : bytes = Uint8List.fromList(source);

  final Uint8List bytes;
  bool failNextFlush = false;
  int writes = 0;
  Completer<void>? _readGate;
  Completer<void>? _readStarted;
  int? _blockedWriteOffset;
  Completer<void>? _writeGate;
  Completer<void>? _writeStarted;

  Future<void> get readStarted => _readStarted?.future ?? Future<void>.value();
  Future<void> get writeStarted =>
      _writeStarted?.future ?? Future<void>.value();

  void blockNextRead() {
    _readGate = Completer<void>();
    _readStarted = Completer<void>();
  }

  void releaseRead() {
    final gate = _readGate;
    if (gate != null && !gate.isCompleted) {
      gate.complete();
    }
  }

  void blockNextWriteAt(int offset) {
    _blockedWriteOffset = offset;
    _writeGate = Completer<void>();
    _writeStarted = Completer<void>();
  }

  void releaseWrite() {
    final gate = _writeGate;
    if (gate != null && !gate.isCompleted) {
      gate.complete();
    }
  }

  @override
  String get absolutePath => r'C:\test\close-race.hc';

  @override
  VeraCryptContainerIdentity get identity => const VeraCryptContainerIdentity(
    volumeSerial: '000000001234abcd',
    fileIndex: '00112233445566778899aabbccddeeff',
  );

  @override
  bool isClosed = false;

  @override
  Future<void> close() async {
    isClosed = true;
  }

  @override
  Future<VeraCryptContainerAccessState> captureState() async {
    _ensureOpen();
    return VeraCryptContainerAccessState(
      identity: identity,
      length: bytes.length,
      modifiedMicrosUtc: 123456789,
    );
  }

  @override
  Future<void> flush() async {
    _ensureOpen();
    if (failNextFlush) {
      failNextFlush = false;
      throw StateError('injected flush failure');
    }
  }

  @override
  Future<int> length() async {
    _ensureOpen();
    return bytes.length;
  }

  @override
  Future<Uint8List> readAt(int offset, int length) async {
    _ensureOpen();
    final started = _readStarted;
    final gate = _readGate;
    if (started != null && !started.isCompleted) {
      started.complete();
    }
    await gate?.future;
    if (identical(_readStarted, started)) {
      _readStarted = null;
    }
    if (identical(_readGate, gate)) {
      _readGate = null;
    }
    _ensureOpen();
    return Uint8List.fromList(bytes.sublist(offset, offset + length));
  }

  @override
  Future<VeraCryptContainerIdentity> verifyIdentity() async {
    _ensureOpen();
    return identity;
  }

  @override
  Future<void> writeAt(int offset, Uint8List source) async {
    _ensureOpen();
    await _waitForWriteGate(offset);
    _ensureOpen();
    writes++;
    bytes.setRange(offset, offset + source.length, source);
  }

  Future<void> _waitForWriteGate(int offset) async {
    if (offset != _blockedWriteOffset) {
      return;
    }
    final started = _writeStarted;
    final gate = _writeGate;
    if (started != null && !started.isCompleted) {
      started.complete();
    }
    await gate?.future;
    if (identical(_writeStarted, started)) {
      _writeStarted = null;
    }
    if (identical(_writeGate, gate)) {
      _writeGate = null;
      _blockedWriteOffset = null;
    }
  }

  void _ensureOpen() {
    if (isClosed) {
      throw StateError('closed');
    }
  }
}
