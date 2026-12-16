import 'dependencies.dart';
import 'support.dart';

void registerCryptoFileStoreTests(CryptoFileStoreTestContext context) {
  _registerPromotesOnlyAFullyAuthenticatedPlaintextFile(context);
  _registerNonTruncatingPendingReopenPreservesANonEmptySymlinkVictim(context);
  _registerAnExistingOutputIsRejectedWithoutChangingItsBytes(context);
  _registerATargetAppearingBeforeCommitRemainsByteForByteUnchanged(context);
  _registerPreExpiredBudgetNeverCreatesAMissingOutputParent(context);
  _registerRejectsSameLengthPendingFileMutationBeforePromotion(context);
  _registerDeletesPendingPlaintextWhenFinalTranscriptAuthenticationFails(
    context,
  );
  _registerDeletesPendingPlaintextWhenTheTotalBudgetExpires(context);
  _registerDoesNotTurnACompletedFinalRenameIntoATimeoutFailure(context);
}

void _registerPromotesOnlyAFullyAuthenticatedPlaintextFile(
  CryptoFileStoreTestContext context,
) {
  test('promotes only a fully authenticated plaintext file', () async {
    final directory = context.directory;
    final service = ToolboxCryptoFileStreamService();
    final store = ToolboxCryptoFileStore(streamService: service);
    final plain = Uint8List.fromList(
      List<int>.generate(300000, (index) => (index * 7) & 0xff),
    );
    final envelope = await service.encryptBytesForTesting(
      plainBytes: plain,
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential(
        'transaction-passphrase',
      ),
    );
    final source = File('${directory.path}${Platform.pathSeparator}source.vsc');
    await source.writeAsBytes(envelope, flush: true);
    final target = File('${directory.path}${Platform.pathSeparator}plain.bin');

    final result = await store.decryptFile(
      sourcePath: source.path,
      expectedSourceLength: envelope.length,
      targetPath: target.path,
      credential: createAutoDisposedNativeTestCredential(
        'transaction-passphrase',
      ),
    );

    expect(result.outputPath, target.absolute.path);
    expect(await target.readAsBytes(), plain);
    expect(await cryptoFileStreamTestPendingFiles(directory), isEmpty);
  });
}

void _registerNonTruncatingPendingReopenPreservesANonEmptySymlinkVictim(
  CryptoFileStoreTestContext context,
) {
  test(
    'non-truncating pending reopen preserves a non-empty symlink victim',
    () async {
      final directory = context.directory;
      final victim = File(
        '${directory.path}${Platform.pathSeparator}non-empty-victim.bin',
      );
      final victimSnapshot = Uint8List.fromList(
        List<int>.generate(257, (index) => (index * 41 + 9) & 0xff),
      );
      await victim.writeAsBytes(victimSnapshot, flush: true);
      final probe = Link(
        '${directory.path}${Platform.pathSeparator}symlink-probe',
      );
      try {
        await probe.create(victim.path);
        await probe.delete();
      } on FileSystemException {
        // Windows without Developer Mode may not permit unprivileged symlink
        // creation. The same attack is covered on every host that supports
        // real filesystem links.
        return;
      }

      final plain = Uint8List.fromList(
        List<int>.generate(4096, (index) => (index * 17 + 3) & 0xff),
      );
      final source = File(
        '${directory.path}${Platform.pathSeparator}symlink-source.bin',
      );
      await source.writeAsBytes(plain, flush: true);
      final target = File(
        '${directory.path}${Platform.pathSeparator}symlink-output.vsc',
      );
      final store = ToolboxCryptoFileStore(
        beforePendingOutputOpenForTesting: (pending) async {
          await pending.delete();
          await Link(pending.path).create(victim.path);
        },
      );

      await expectLater(
        store.encryptFile(
          sourcePath: source.path,
          expectedSourceLength: plain.length,
          targetPath: target.path,
          algorithm: ToolboxCryptoAlgorithm.aesGcm,
          strength: ToolboxCryptoStrength.standard,
          credential: createAutoDisposedNativeTestCredential(
            'pending-symlink-victim-passphrase',
          ),
        ),
        throwsA(anything),
      );

      expect(await victim.readAsBytes(), victimSnapshot);
      expect(await target.exists(), isFalse);
      expect(await cryptoFileStreamTestPendingFiles(directory), isEmpty);
    },
  );
}

void _registerAnExistingOutputIsRejectedWithoutChangingItsBytes(
  CryptoFileStoreTestContext context,
) {
  test('an existing output is rejected without changing its bytes', () async {
    final directory = context.directory;
    final source = File(
      '${directory.path}${Platform.pathSeparator}existing-source.bin',
    );
    final sourceBytes = Uint8List.fromList(<int>[1, 3, 5, 7, 9]);
    await source.writeAsBytes(sourceBytes, flush: true);
    final target = File(
      '${directory.path}${Platform.pathSeparator}existing-output.vsc',
    );
    final targetSnapshot = Uint8List.fromList(<int>[90, 80, 70, 60]);
    await target.writeAsBytes(targetSnapshot, flush: true);

    await expectLater(
      ToolboxCryptoFileStore().encryptFile(
        sourcePath: source.path,
        expectedSourceLength: sourceBytes.length,
        targetPath: target.path,
        algorithm: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: createAutoDisposedNativeTestCredential(
          'existing-target-passphrase',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );

    expect(await target.readAsBytes(), targetSnapshot);
    expect(await cryptoFileStreamTestPendingFiles(directory), isEmpty);
  });
}

void _registerATargetAppearingBeforeCommitRemainsByteForByteUnchanged(
  CryptoFileStoreTestContext context,
) {
  test(
    'a target appearing before commit remains byte-for-byte unchanged',
    () async {
      final directory = context.directory;
      final source = File(
        '${directory.path}${Platform.pathSeparator}late-target-source.bin',
      );
      final sourceBytes = Uint8List.fromList(
        List<int>.generate(2048, (index) => (index * 23) & 0xff),
      );
      await source.writeAsBytes(sourceBytes, flush: true);
      final target = File(
        '${directory.path}${Platform.pathSeparator}late-target.vsc',
      );
      final targetSnapshot = Uint8List.fromList(<int>[4, 8, 15, 16, 23, 42]);
      final store = ToolboxCryptoFileStore(
        beforePersistedOutputVerification: (_) async {
          await target.writeAsBytes(targetSnapshot, flush: true);
        },
      );

      await expectLater(
        store.encryptFile(
          sourcePath: source.path,
          expectedSourceLength: sourceBytes.length,
          targetPath: target.path,
          algorithm: ToolboxCryptoAlgorithm.aesGcm,
          strength: ToolboxCryptoStrength.standard,
          credential: createAutoDisposedNativeTestCredential(
            'late-target-passphrase',
          ),
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );

      expect(await target.readAsBytes(), targetSnapshot);
      expect(await cryptoFileStreamTestPendingFiles(directory), isEmpty);
    },
  );
}

void _registerPreExpiredBudgetNeverCreatesAMissingOutputParent(
  CryptoFileStoreTestContext context,
) {
  test('pre-expired budget never creates a missing output parent', () async {
    final directory = context.directory;
    final source = File(
      '${directory.path}${Platform.pathSeparator}pre-cancel-source.bin',
    );
    final sourceBytes = Uint8List.fromList(<int>[2, 4, 6, 8]);
    await source.writeAsBytes(sourceBytes, flush: true);
    final missingParent = Directory(
      '${directory.path}${Platform.pathSeparator}must-not-be-created',
    );
    final target = File(
      '${missingParent.path}${Platform.pathSeparator}output.vsc',
    );
    final budget = ToolboxCryptoOperationBudget.forTesting(
      maximumElapsed: const Duration(seconds: 1),
      maximumAsyncWait: const Duration(milliseconds: 100),
      elapsed: () => const Duration(seconds: 1),
    );

    await expectLater(
      ToolboxCryptoFileStore().encryptFile(
        sourcePath: source.path,
        expectedSourceLength: sourceBytes.length,
        targetPath: target.path,
        algorithm: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: createAutoDisposedNativeTestCredential(
          'pre-cancel-passphrase',
        ),
        operationBudget: budget,
      ),
      throwsA(cryptoFileStreamTestTimeBudgetExceeded()),
    );

    expect(await missingParent.exists(), isFalse);
    expect(await source.readAsBytes(), sourceBytes);
  });
}

void _registerRejectsSameLengthPendingFileMutationBeforePromotion(
  CryptoFileStoreTestContext context,
) {
  test('rejects same-length pending-file mutation before promotion', () async {
    final directory = context.directory;
    final source = File(
      '${directory.path}${Platform.pathSeparator}plain-source.bin',
    );
    final plain = Uint8List.fromList(
      List<int>.generate(4096, (index) => (index * 13) & 0xff),
    );
    await source.writeAsBytes(plain, flush: true);
    final target = File(
      '${directory.path}${Platform.pathSeparator}encrypted.vsc',
    );
    final store = ToolboxCryptoFileStore(
      beforePersistedOutputVerification: (pending) async {
        final bytes = await pending.readAsBytes();
        bytes[bytes.length ~/ 2] ^= 0x40;
        await pending.writeAsBytes(bytes, flush: true);
      },
    );

    await expectLater(
      store.encryptFile(
        sourcePath: source.path,
        expectedSourceLength: plain.length,
        targetPath: target.path,
        algorithm: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: createAutoDisposedNativeTestCredential(
          'persisted-digest-passphrase',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(await target.exists(), isFalse);
    expect(await cryptoFileStreamTestPendingFiles(directory), isEmpty);
  });
}

void _registerDeletesPendingPlaintextWhenFinalTranscriptAuthenticationFails(
  CryptoFileStoreTestContext context,
) {
  test(
    'deletes pending plaintext when final transcript authentication fails',
    () async {
      final directory = context.directory;
      final service = ToolboxCryptoFileStreamService();
      final store = ToolboxCryptoFileStore(streamService: service);
      final plain = Uint8List.fromList(
        List<int>.generate(280000, (index) => (index * 11) & 0xff),
      );
      final envelope = await service.encryptBytesForTesting(
        plainBytes: plain,
        algorithm: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: createAutoDisposedNativeTestCredential(
          'transaction-passphrase',
        ),
      );
      // Change only the final binary HMAC. All AEAD chunks therefore decrypt
      // first, then fixed-size transcript authentication fails.
      envelope[envelope.length - 1] ^= 0x01;
      final source = File('${directory.path}${Platform.pathSeparator}bad.vsc');
      await source.writeAsBytes(envelope, flush: true);
      final target = File(
        '${directory.path}${Platform.pathSeparator}plain.bin',
      );

      await expectLater(
        store.decryptFile(
          sourcePath: source.path,
          expectedSourceLength: envelope.length,
          targetPath: target.path,
          credential: createAutoDisposedNativeTestCredential(
            'transaction-passphrase',
          ),
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
      expect(await target.exists(), isFalse);
      expect(await cryptoFileStreamTestPendingFiles(directory), isEmpty);
    },
  );
}

void _registerDeletesPendingPlaintextWhenTheTotalBudgetExpires(
  CryptoFileStoreTestContext context,
) {
  test('deletes pending plaintext when the total budget expires', () async {
    final directory = context.directory;
    final budgetEnvelope = context.budgetEnvelope;
    var elapsed = Duration.zero;
    final source = File(
      '${directory.path}${Platform.pathSeparator}budget-source.vsc',
    );
    final sourceSnapshot = Uint8List.fromList(budgetEnvelope);
    await source.writeAsBytes(sourceSnapshot, flush: true);
    final target = File(
      '${directory.path}${Platform.pathSeparator}budget-plain.bin',
    );
    final store = ToolboxCryptoFileStore(
      beforePersistedOutputVerification: (_) {
        elapsed = const Duration(minutes: 1);
      },
    );
    final budget = ToolboxCryptoOperationBudget.forTesting(
      maximumElapsed: const Duration(minutes: 1),
      maximumAsyncWait: const Duration(seconds: 1),
      elapsed: () => elapsed,
    );

    await expectLater(
      store.decryptFile(
        sourcePath: source.path,
        expectedSourceLength: sourceSnapshot.length,
        targetPath: target.path,
        credential: createAutoDisposedNativeTestCredential(
          'budget-transaction-passphrase',
        ),
        operationBudget: budget,
      ),
      throwsA(cryptoFileStreamTestTimeBudgetExceeded()),
    );
    expect(await target.exists(), isFalse);
    expect(await cryptoFileStreamTestPendingFiles(directory), isEmpty);
    expect(await source.readAsBytes(), sourceSnapshot);
  });
}

void _registerDoesNotTurnACompletedFinalRenameIntoATimeoutFailure(
  CryptoFileStoreTestContext context,
) {
  test(
    'does not turn a completed final rename into a timeout failure',
    () async {
      final directory = context.directory;
      final budgetPlain = context.budgetPlain;
      final budgetEnvelope = context.budgetEnvelope;
      final source = File(
        '${directory.path}${Platform.pathSeparator}commit-source.vsc',
      );
      await source.writeAsBytes(budgetEnvelope, flush: true);
      final target = File(
        '${directory.path}${Platform.pathSeparator}commit-plain.bin',
      );
      final budget = ToolboxCryptoOperationBudget.forTesting(
        maximumElapsed: const Duration(minutes: 1),
        maximumAsyncWait: const Duration(seconds: 1),
        elapsed: () =>
            target.existsSync() ? const Duration(minutes: 1) : Duration.zero,
      );

      final result = await ToolboxCryptoFileStore().decryptFile(
        sourcePath: source.path,
        expectedSourceLength: budgetEnvelope.length,
        targetPath: target.path,
        credential: createAutoDisposedNativeTestCredential(
          'budget-transaction-passphrase',
        ),
        operationBudget: budget,
      );

      expect(result.outputPath, target.absolute.path);
      expect(await target.readAsBytes(), budgetPlain);
      expect(await cryptoFileStreamTestPendingFiles(directory), isEmpty);
    },
  );
}
