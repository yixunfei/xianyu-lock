import 'dependencies.dart';
import 'support.dart';

void registerPasswordVaultFileStoreLockResourceTests(
  PasswordVaultFileStoreTestContext context,
) {
  _registerBoundsAggregateRecoveryBytesBeforeReadingTheNextFile(context);
  _registerGloballyBoundsRecoveryCandidatesAndAuthenticationAttempts(context);
  _registerBoundsRecoveryDirectoryEnumeration(context);
  _registerFailsClosedAfterABoundedOSLockWait(context);
  _registerSerializesDirectoryWideSidecarReservationsAcrossVaultTargets(
    context,
  );
  _registerRejectsSymlinkVaultAndLockLeavesWithoutFollowingThem(context);
  _registerRejectsADirectorySidecarLockSymlink(context);
  _registerValidatesTheCallerCandidateWithoutFullFileSnapshots(context);
  _registerInterruptionBeforeSourceDisplacementNeverPromotesPendingBytes(
    context,
  );
  _registerCancellationAfterSourceDisplacementRestoresExactSource(context);
  _registerCandidateBudgetFailsClosedWithoutTouchingExistingFiles(context);
}

void _registerBoundsAggregateRecoveryBytesBeforeReadingTheNextFile(
  PasswordVaultFileStoreTestContext context,
) {
  test('password vault bounds aggregate recovery bytes before reading the next file', () async {
    final file = context.file;
    final first = File(
      '${file.path}.dddddddddddddddddddddddddddddddd.recovery',
    );
    final second = File(
      '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pending',
    );
    await first.writeAsBytes(
      passwordVaultFileStoreTestLargeValidBytes(80, 1),
      flush: true,
    );
    await second.writeAsBytes(
      passwordVaultFileStoreTestLargeValidBytes(80, 2),
      flush: true,
    );
    final observed = <int>[];
    final bounded = createPureDartPasswordVaultFileStore(
      maxBytes: 128,
      maxRecoveryScanBytes: 120,
      ioChunkObserverForTesting: observed.add,
    );

    await expectLater(
      bounded.inspectRecoveryCandidates(file: file),
      throwsA(
        isA<ToolboxPasswordVaultFileStoreException>().having(
          (error) => error.code,
          'code',
          ToolboxPasswordVaultFileStoreError.resourceLimit,
        ),
      ),
    );

    expect(observed.fold<int>(0, (sum, length) => sum + length), 80);
    expect(await first.length(), 80);
    expect(await second.length(), 80);
  });
}

void _registerGloballyBoundsRecoveryCandidatesAndAuthenticationAttempts(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'globally bounds recovery candidates and authentication attempts',
    () async {
      final directory = context.directory;
      final file = context.file;
      final first = File(
        '${file.path}.dddddddddddddddddddddddddddddddd.recovery',
      );
      final otherTarget = File(
        '${directory.path}${Platform.pathSeparator}other.vspvault',
      );
      final second = File(
        '${otherTarget.path}.eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee.recovery',
      );
      await first.writeAsBytes(
        passwordVaultFileStoreTestValidBytes(1),
        flush: true,
      );
      await second.writeAsBytes(
        passwordVaultFileStoreTestValidBytes(2),
        flush: true,
      );
      final candidateLimited = createPureDartPasswordVaultFileStore(
        maxBytes: 1024,
        maxRecoveryCandidates: 1,
      );

      await expectLater(
        candidateLimited.inspectRecoveryDirectory(directory: directory),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.resourceLimit,
          ),
        ),
      );

      var authenticationCalls = 0;
      final authenticationLimited = createPureDartPasswordVaultFileStore(
        maxBytes: 1024,
        maxRecoveryAuthenticationAttempts: 1,
      );
      final sameTargetSecond = File(
        '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pending',
      );
      await sameTargetSecond.writeAsBytes(
        passwordVaultFileStoreTestValidBytes(3),
        flush: true,
      );
      await expectLater(
        authenticationLimited.inspectRecoveryCandidates(
          file: file,
          authenticator: (bytes) {
            authenticationCalls += 1;
            passwordVaultFileStoreTestValidateVault(bytes);
          },
        ),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.resourceLimit,
          ),
        ),
      );
      expect(authenticationCalls, 0);
    },
  );
}

void _registerBoundsRecoveryDirectoryEnumeration(
  PasswordVaultFileStoreTestContext context,
) {
  test('bounds recovery directory enumeration', () async {
    final directory = context.directory;
    final file = context.file;
    await File('${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery')
        .writeAsBytes(passwordVaultFileStoreTestValidBytes(1), flush: true);
    await File('${directory.path}${Platform.pathSeparator}unrelated.bin')
        .writeAsBytes(<int>[1], flush: true);
    final bounded = createPureDartPasswordVaultFileStore(
      maxBytes: 1024,
      maxRecoveryDirectoryEntries: 1,
    );

    await expectLater(
      bounded.inspectRecoveryDirectory(directory: directory),
      throwsA(
        isA<ToolboxPasswordVaultFileStoreException>().having(
          (error) => error.code,
          'code',
          ToolboxPasswordVaultFileStoreError.resourceLimit,
        ),
      ),
    );
  });
}

void _registerFailsClosedAfterABoundedOSLockWait(
  PasswordVaultFileStoreTestContext context,
) {
  test('fails closed after a bounded OS lock wait', () async {
    final file = context.file;
    await file.writeAsBytes(
      passwordVaultFileStoreTestValidBytes(1),
      flush: true,
    );
    final lock = await File('${file.path}.lock').open(mode: FileMode.append);
    await lock.lock(FileLock.exclusive);
    final bounded = createPureDartPasswordVaultFileStore(
      maxBytes: 1024,
      fileLockTimeoutForTesting: const Duration(milliseconds: 80),
      fileLockRetryDelayForTesting: const Duration(milliseconds: 10),
    );
    final stopwatch = Stopwatch()..start();
    try {
      await expectLater(
        bounded.inspectTargetVersion(file),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.unavailable,
          ),
        ),
      );
      expect(stopwatch.elapsed, lessThan(const Duration(seconds: 2)));
    } finally {
      await lock.unlock();
      await lock.close();
    }
  });
}

void _registerSerializesDirectoryWideSidecarReservationsAcrossVaultTargets(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'serializes directory-wide sidecar reservations across vault targets',
    () async {
      final directory = context.directory;
      final firstTarget = File(
        '${directory.path}${Platform.pathSeparator}first.vspvault',
      );
      final secondTarget = File(
        '${directory.path}${Platform.pathSeparator}second.vspvault',
      );
      final firstReachedCommit = Completer<void>();
      final releaseFirst = Completer<void>();
      final firstStore = createPureDartPasswordVaultFileStore(
        maxBytes: 1024,
        beforeTargetRenameForTesting: (_) async {
          firstReachedCommit.complete();
          await releaseFirst.future;
        },
      );
      final competingStore = createPureDartPasswordVaultFileStore(
        maxBytes: 1024,
        fileLockTimeoutForTesting: const Duration(milliseconds: 80),
        fileLockRetryDelayForTesting: const Duration(milliseconds: 10),
      );

      final firstWrite = firstStore.writeAtomically(
        file: firstTarget,
        bytes: passwordVaultFileStoreTestValidBytes(11),
        expectedSha256: null,
        validator: passwordVaultFileStoreTestValidateVault,
      );
      await firstReachedCommit.future;
      try {
        await expectLater(
          competingStore.writeAtomically(
            file: secondTarget,
            bytes: passwordVaultFileStoreTestValidBytes(12),
            expectedSha256: null,
            validator: passwordVaultFileStoreTestValidateVault,
          ),
          throwsA(
            isA<ToolboxPasswordVaultFileStoreException>().having(
              (error) => error.code,
              'code',
              ToolboxPasswordVaultFileStoreError.unavailable,
            ),
          ),
        );
        expect(await secondTarget.exists(), isFalse);
      } finally {
        releaseFirst.complete();
      }
      await firstWrite;
      expect(
        await firstTarget.readAsBytes(),
        passwordVaultFileStoreTestValidBytes(11),
      );
    },
    timeout: const Timeout(Duration(minutes: 1)),
  );
}

void _registerRejectsSymlinkVaultAndLockLeavesWithoutFollowingThem(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'rejects symlink vault and lock leaves without following them',
    () async {
      final directory = context.directory;
      final file = context.file;
      final store = context.store;
      final outsideVault = File(
        '${directory.path}${Platform.pathSeparator}outside-vault.bin',
      );
      final outsideLock = File(
        '${directory.path}${Platform.pathSeparator}outside-lock.bin',
      );
      await outsideVault.writeAsBytes(
        passwordVaultFileStoreTestValidBytes(9),
        flush: true,
      );
      await outsideLock.writeAsBytes(<int>[1, 2, 3], flush: true);
      final vaultLink = Link(file.path);
      try {
        await vaultLink.create(outsideVault.path);
      } on FileSystemException {
        return;
      }
      await expectLater(
        store.inspectTargetVersion(file),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.corrupt,
          ),
        ),
      );
      await vaultLink.delete();
      await file.writeAsBytes(
        passwordVaultFileStoreTestValidBytes(10),
        flush: true,
      );
      final lockPath = '${file.path}.lock';
      final existingLock = File(lockPath);
      if (await existingLock.exists()) {
        await existingLock.delete();
      }
      final lockLink = Link(lockPath);
      await lockLink.create(outsideLock.path);
      await expectLater(
        store.inspectTargetVersion(file),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.unavailable,
          ),
        ),
      );
      expect(
        await outsideVault.readAsBytes(),
        passwordVaultFileStoreTestValidBytes(9),
      );
      expect(await outsideLock.readAsBytes(), <int>[1, 2, 3]);
    },
  );
}

void _registerRejectsADirectorySidecarLockSymlink(
  PasswordVaultFileStoreTestContext context,
) {
  test('rejects a directory sidecar-lock symlink', () async {
    final directory = context.directory;
    final file = context.file;
    final store = context.store;
    final outsideLock = File(
      '${directory.path}${Platform.pathSeparator}outside-directory-lock.bin',
    );
    final original = Uint8List.fromList(<int>[7, 6, 5, 4]);
    await outsideLock.writeAsBytes(original, flush: true);
    final directoryLock = Link(
      '${directory.path}${Platform.pathSeparator}'
      '.cvt_password_vault_sidecars.lock',
    );
    try {
      await directoryLock.create(outsideLock.path);
    } on FileSystemException {
      return;
    }

    await expectLater(
      store.writeAtomically(
        file: file,
        bytes: passwordVaultFileStoreTestValidBytes(31),
        expectedSha256: null,
        validator: passwordVaultFileStoreTestValidateVault,
      ),
      throwsA(
        isA<ToolboxPasswordVaultFileStoreException>().having(
          (error) => error.code,
          'code',
          ToolboxPasswordVaultFileStoreError.unavailable,
        ),
      ),
    );
    expect(await outsideLock.readAsBytes(), original);
    expect(
      await FileSystemEntity.type(directoryLock.path, followLinks: false),
      FileSystemEntityType.link,
    );
  });
}

void _registerValidatesTheCallerCandidateWithoutFullFileSnapshots(
  PasswordVaultFileStoreTestContext context,
) {
  test('validates the caller candidate without full-file snapshots', () async {
    final file = context.file;
    final candidate = passwordVaultFileStoreTestLargeValidBytes(192 * 1024, 7);
    final streamingStore = createPureDartPasswordVaultFileStore(
      maxBytes: 512 * 1024,
    );
    var validations = 0;

    await streamingStore.writeAtomically(
      file: file,
      bytes: candidate,
      expectedSha256: null,
      validator: (seen) {
        validations += 1;
        expect(identical(seen, candidate), isTrue);
        passwordVaultFileStoreTestValidateLargeVault(seen);
      },
    );

    expect(validations, 1);
    expect(await file.readAsBytes(), candidate);
  });
}

void _registerInterruptionBeforeSourceDisplacementNeverPromotesPendingBytes(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'interruption before source displacement never promotes pending bytes',
    () async {
      final file = context.file;
      final committed = passwordVaultFileStoreTestValidBytes(31);
      await file.writeAsBytes(committed, flush: true);
      final expected = sha256.convert(committed).toString();
      final interruptedStore = createPureDartPasswordVaultFileStore(
        maxBytes: 1024,
        beforeTargetRenameForTesting: (_) {
          throw StateError('simulated interruption');
        },
      );

      await expectLater(
        interruptedStore.writeAtomically(
          file: file,
          bytes: passwordVaultFileStoreTestValidBytes(32),
          expectedSha256: expected,
          validator: passwordVaultFileStoreTestValidateVault,
        ),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.writeFailed,
          ),
        ),
      );

      expect(await file.readAsBytes(), committed);
      final candidates = await interruptedStore.inspectRecoveryCandidates(
        file: file,
      );
      final pending = candidates.singleWhere(
        (candidate) =>
            candidate.kind == ToolboxPasswordVaultRecoveryCandidateKind.pending,
      );
      expect(
        await File(pending.path).readAsBytes(),
        passwordVaultFileStoreTestValidBytes(32),
      );
    },
  );
}

void _registerCancellationAfterSourceDisplacementRestoresExactSource(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'cancellation after source displacement restores exact source',
    () async {
      final file = context.file;
      final store = context.store;
      final committed = passwordVaultFileStoreTestValidBytes(41);
      final candidate = passwordVaultFileStoreTestValidBytes(42);
      await file.writeAsBytes(committed, flush: true);
      final expected = sha256.convert(committed).toString();
      var cancellationProbes = 0;

      await expectLater(
        store.writeAtomically(
          file: file,
          bytes: candidate,
          expectedSha256: expected,
          validator: passwordVaultFileStoreTestValidateVault,
          isCancelled: () => ++cancellationProbes == 4,
        ),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.writeFailed,
          ),
        ),
      );

      expect(cancellationProbes, 4);
      expect(await file.readAsBytes(), committed);
      final candidates = await store.inspectRecoveryCandidates(file: file);
      expect(
        candidates.any(
          (item) =>
              item.kind == ToolboxPasswordVaultRecoveryCandidateKind.pending &&
              item.version?.sha256Hex == sha256.convert(candidate).toString(),
        ),
        isTrue,
      );
    },
  );
}

void _registerCandidateBudgetFailsClosedWithoutTouchingExistingFiles(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'candidate budget fails closed without touching existing files',
    () async {
      final file = context.file;
      final limited = createPureDartPasswordVaultFileStore(
        maxBytes: 1024,
        maxRecoveryCandidates: 2,
      );
      final committed = passwordVaultFileStoreTestValidBytes(1);
      await file.writeAsBytes(committed, flush: true);
      final digest = sha256.convert(committed).toString();
      final first = File(
        '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery',
      );
      final second = File(
        '${file.path}.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.pending',
      );
      await first.writeAsBytes(
        passwordVaultFileStoreTestValidBytes(7),
        flush: true,
      );
      await second.writeAsBytes(
        passwordVaultFileStoreTestValidBytes(8),
        flush: true,
      );

      await expectLater(
        limited.writeAtomically(
          file: file,
          bytes: passwordVaultFileStoreTestValidBytes(2),
          expectedSha256: digest,
          validator: passwordVaultFileStoreTestValidateVault,
        ),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.resourceLimit,
          ),
        ),
      );
      expect(await file.readAsBytes(), committed);
      expect(
        await first.readAsBytes(),
        passwordVaultFileStoreTestValidBytes(7),
      );
      expect(
        await second.readAsBytes(),
        passwordVaultFileStoreTestValidBytes(8),
      );
    },
  );
}
