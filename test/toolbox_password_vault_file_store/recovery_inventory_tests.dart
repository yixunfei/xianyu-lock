import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';

import 'dependencies.dart';
import 'support.dart';

void registerPasswordVaultFileStoreRecoveryInventoryTests(
  PasswordVaultFileStoreTestContext context,
) {
  _registerAuthenticationFailurePreservesRecovery(context);
  _registerDoesNotPromoteALoneStructurallyValidPendingCandidate(context);
  _registerNeverReplacesAValidTargetWithAnUncommittedPendingFile(context);
  _registerValidatesCandidatesBeforeTouchingTheCurrentVault(context);
  _registerDirectoryScanPreservesATargetThatOnlyHasARecoveryFile(context);
  _registerPromotesOnlyAnExplicitlyAuthenticatedRecoveryCandidate(context);
  _registerSuccessfulWritesPreserveUnrelatedAndAmbiguousSidecars(context);
  _registerRecoveryPromotionRejectsATargetChangedDuringAuthentication(context);
  _registerRecoveryPromotionIgnoresInspectionByteBudget(context);
  _registerFailedCommitRestoresOnlyItsExactSourceAndPreservesSidecars(context);
  _registerInventoryRecognizesOnlyCanonicalRandomSidecars(context);
  _registerPresenceInventoryDoesNotReadCandidateCiphertext(context);
  _registerPresenceInventoryRejectsANonDirectoryPath(context);
  _registerInventoryReportsScanBudgetDegradation(context);
  _registerStreamsTargetVersionsAndStaleCASObservesSameLengthChanges(context);
  _registerBoundsEveryFileStoreIOChunkTo64KiB(context);
}

void _registerPresenceInventoryRejectsANonDirectoryPath(
  PasswordVaultFileStoreTestContext context,
) {
  test('presence inventory rejects a non-directory path', () async {
    final occupiedPath = File(
      '${context.directory.path}${Platform.pathSeparator}occupied',
    );
    await occupiedPath.writeAsBytes(const <int>[1], flush: true);

    await expectLater(
      context.store.inspectRecoveryDirectoryPresence(
        directory: Directory(occupiedPath.path),
      ),
      throwsA(
        isA<ToolboxPasswordVaultFileStoreException>().having(
          (error) => error.code,
          'code',
          ToolboxPasswordVaultFileStoreError.unavailable,
        ),
      ),
    );
  });
}

void _registerPresenceInventoryDoesNotReadCandidateCiphertext(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'presence inventory recognizes sidecars without reading ciphertext',
    () async {
      final file = context.file;
      final candidate = File(
        '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery',
      );
      await candidate.writeAsBytes(Uint8List(512), flush: true);
      final bounded = createPureDartPasswordVaultFileStore(
        maxBytes: 16,
        maxRecoveryScanBytes: 1,
      );

      final inventory = await bounded.inspectRecoveryDirectoryPresence(
        directory: context.directory,
      );

      expect(inventory.observationComplete, isTrue);
      expect(inventory.discoveredCandidateCount, 1);
      expect(inventory.targetPaths, contains(file.path));
      expect(await candidate.exists(), isTrue);
    },
  );
}

void _registerDoesNotPromoteALoneStructurallyValidPendingCandidate(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'does not promote a lone structurally valid pending candidate',
    () async {
      final file = context.file;
      final store = context.store;
      final pending = File(
        '${file.path}.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.pending',
      );
      final candidate = passwordVaultFileStoreTestValidBytes(4);
      await pending.writeAsBytes(candidate, flush: true);

      await expectLater(
        store.recover(
          file: file,
          validator: passwordVaultFileStoreTestValidateVault,
        ),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.corrupt,
          ),
        ),
      );

      expect(await file.exists(), isFalse);
      expect(await pending.readAsBytes(), candidate);
    },
  );
}

void _registerNeverReplacesAValidTargetWithAnUncommittedPendingFile(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'never replaces a valid target with an uncommitted pending file',
    () async {
      final file = context.file;
      final store = context.store;
      final committed = passwordVaultFileStoreTestValidBytes(1);
      await file.writeAsBytes(committed, flush: true);
      final pending = File(
        '${file.path}.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.pending',
      );
      await pending.writeAsBytes(
        passwordVaultFileStoreTestValidBytes(2),
        flush: true,
      );
      final recovery = File(
        '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery',
      );
      await recovery.writeAsBytes(
        passwordVaultFileStoreTestValidBytes(3),
        flush: true,
      );

      final result = await store.recover(
        file: file,
        validator: passwordVaultFileStoreTestValidateVault,
      );

      expect(result.action, ToolboxPasswordVaultRecoveryAction.keptTarget);
      expect(await file.readAsBytes(), committed);
      expect(await pending.exists(), isTrue);
      expect(
        await recovery.readAsBytes(),
        passwordVaultFileStoreTestValidBytes(3),
      );
    },
  );
}

void _registerValidatesCandidatesBeforeTouchingTheCurrentVault(
  PasswordVaultFileStoreTestContext context,
) {
  test('validates candidates before touching the current vault', () async {
    final file = context.file;
    final store = context.store;
    final committed = passwordVaultFileStoreTestValidBytes(1);
    await file.writeAsBytes(committed, flush: true);
    final digest = sha256.convert(committed).toString();

    expect(
      () => store.writeAtomically(
        file: file,
        bytes: Uint8List.fromList(<int>[0, 1, 2]),
        expectedSha256: digest,
        validator: passwordVaultFileStoreTestValidateVault,
      ),
      throwsA(
        isA<ToolboxPasswordVaultFileStoreException>().having(
          (error) => error.code,
          'code',
          ToolboxPasswordVaultFileStoreError.corrupt,
        ),
      ),
    );
    expect(await file.readAsBytes(), committed);
  });
}

void _registerDirectoryScanPreservesATargetThatOnlyHasARecoveryFile(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'directory scan preserves a target that only has a recovery file',
    () async {
      final directory = context.directory;
      final file = context.file;
      final store = context.store;
      final committed = passwordVaultFileStoreTestValidBytes(5);
      final recovery = File(
        '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery',
      );
      await recovery.writeAsBytes(committed, flush: true);

      await store.recoverDirectory(
        directory: directory,
        validator: passwordVaultFileStoreTestValidateVault,
      );

      expect(await file.exists(), isFalse);
      expect(await recovery.readAsBytes(), committed);
    },
  );
}

void _registerPromotesOnlyAnExplicitlyAuthenticatedRecoveryCandidate(
  PasswordVaultFileStoreTestContext context,
) {
  test('password vault promotes only an explicitly authenticated recovery candidate', () async {
    final directory = context.directory;
    final file = context.file;
    final store = context.store;
    final current = passwordVaultFileStoreTestValidBytes(7);
    final previous = passwordVaultFileStoreTestValidBytes(6);
    await file.writeAsBytes(current, flush: true);
    final recovery = File(
      '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery',
    );
    await recovery.writeAsBytes(previous, flush: true);

    final groups = await store.inspectRecoveryDirectory(directory: directory);
    expect(groups, hasLength(1));
    expect(groups.single.targetPath, file.path);
    final candidate = groups.single.candidates.single;
    expect(candidate.kind, ToolboxPasswordVaultRecoveryCandidateKind.recovery);
    expect(candidate.version, isNotNull);
    final expectedTarget = ToolboxPasswordVaultFileVersion.fromBytes(current);

    await expectLater(
      store.promoteAuthenticatedRecoveryCandidate(
        target: file,
        candidate: recovery,
        expectedCandidate: candidate.version!,
        expectedTarget: expectedTarget,
        authenticator: passwordVaultFileStoreTestValidateVault,
        userAuthorized: false,
      ),
      throwsA(
        isA<ToolboxPasswordVaultFileStoreException>().having(
          (error) => error.code,
          'code',
          ToolboxPasswordVaultFileStoreError.invalidInput,
        ),
      ),
    );
    expect(await file.readAsBytes(), current);
    expect(await recovery.exists(), isTrue);

    final promoted = await store.promoteAuthenticatedRecoveryCandidate(
      target: file,
      candidate: recovery,
      expectedCandidate: candidate.version!,
      expectedTarget: expectedTarget,
      authenticator: (bytes) {
        passwordVaultFileStoreTestValidateVault(bytes);
        if (bytes.last != previous.last) {
          throw const FormatException('wrong recovery revision');
        }
      },
      userAuthorized: true,
    );
    expect(promoted.matches(candidate.version!), isTrue);
    expect(await file.readAsBytes(), previous);
    expect(await recovery.exists(), isFalse);
    final remaining = await store.inspectRecoveryCandidates(file: file);
    expect(
      remaining.any(
        (item) =>
            item.kind == ToolboxPasswordVaultRecoveryCandidateKind.failedCommit,
      ),
      isTrue,
    );
  });
}

void _registerSuccessfulWritesPreserveUnrelatedAndAmbiguousSidecars(
  PasswordVaultFileStoreTestContext context,
) {
  test('successful writes preserve unrelated and ambiguous sidecars', () async {
    final directory = context.directory;
    final file = context.file;
    final store = context.store;
    final committed = passwordVaultFileStoreTestValidBytes(1);
    await file.writeAsBytes(committed, flush: true);
    final digest = sha256.convert(committed).toString();
    final fixedRecovery = File('${file.path}.recovery');
    final randomPending = File(
      '${file.path}.11111111111111111111111111111111.pending',
    );
    final randomFailed = File(
      '${file.path}.22222222222222222222222222222222.failed',
    );
    final ambiguous = File('${file.path}.not-a-token.recovery');
    final unrelatedTarget = File(
      '${directory.path}${Platform.pathSeparator}'
      'other.vspvault.33333333333333333333333333333333.pending',
    );
    await fixedRecovery.writeAsBytes(
      passwordVaultFileStoreTestValidBytes(7),
      flush: true,
    );
    await randomPending.writeAsBytes(
      passwordVaultFileStoreTestValidBytes(8),
      flush: true,
    );
    await randomFailed.writeAsBytes(
      passwordVaultFileStoreTestValidBytes(9),
      flush: true,
    );
    await ambiguous.writeAsBytes(
      passwordVaultFileStoreTestValidBytes(6),
      flush: true,
    );
    await unrelatedTarget.writeAsBytes(
      passwordVaultFileStoreTestValidBytes(5),
      flush: true,
    );

    await store.writeAtomically(
      file: file,
      bytes: passwordVaultFileStoreTestValidBytes(2),
      expectedSha256: digest,
      validator: passwordVaultFileStoreTestValidateVault,
    );

    expect(await file.readAsBytes(), passwordVaultFileStoreTestValidBytes(2));
    expect(
      await fixedRecovery.readAsBytes(),
      passwordVaultFileStoreTestValidBytes(7),
    );
    expect(
      await randomPending.readAsBytes(),
      passwordVaultFileStoreTestValidBytes(8),
    );
    expect(
      await randomFailed.readAsBytes(),
      passwordVaultFileStoreTestValidBytes(9),
    );
    expect(
      await ambiguous.readAsBytes(),
      passwordVaultFileStoreTestValidBytes(6),
    );
    expect(
      await unrelatedTarget.readAsBytes(),
      passwordVaultFileStoreTestValidBytes(5),
    );
    final candidates = await store.inspectRecoveryCandidates(file: file);
    expect(candidates, hasLength(2));
    expect(
      candidates.map((candidate) => candidate.kind).toSet(),
      <ToolboxPasswordVaultRecoveryCandidateKind>{
        ToolboxPasswordVaultRecoveryCandidateKind.pending,
        ToolboxPasswordVaultRecoveryCandidateKind.failedCommit,
      },
    );
  });
}

void _registerRecoveryPromotionRejectsATargetChangedDuringAuthentication(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'recovery promotion rejects a target changed during authentication',
    () async {
      final file = context.file;
      final store = context.store;
      final current = passwordVaultFileStoreTestValidBytes(21);
      final replacement = passwordVaultFileStoreTestValidBytes(22);
      final previous = passwordVaultFileStoreTestValidBytes(20);
      await file.writeAsBytes(current, flush: true);
      final recovery = File(
        '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery',
      );
      await recovery.writeAsBytes(previous, flush: true);
      final expectedCandidate = ToolboxPasswordVaultFileVersion.fromBytes(
        previous,
      );
      final expectedTarget = ToolboxPasswordVaultFileVersion.fromBytes(current);
      var changed = false;

      await expectLater(
        store.promoteAuthenticatedRecoveryCandidate(
          target: file,
          candidate: recovery,
          expectedCandidate: expectedCandidate,
          expectedTarget: expectedTarget,
          authenticator: (bytes) async {
            passwordVaultFileStoreTestValidateVault(bytes);
            if (!changed) {
              changed = true;
              await file.writeAsBytes(replacement, flush: true);
            }
          },
          userAuthorized: true,
        ),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.conflict,
          ),
        ),
      );

      expect(await file.readAsBytes(), replacement);
      expect(await recovery.readAsBytes(), previous);
    },
  );
}

void _registerRecoveryPromotionIgnoresInspectionByteBudget(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'recovery promotion is independent from the inspection byte budget',
    () async {
      final file = context.file;
      final current = passwordVaultFileStoreTestValidBytes(24);
      final previous = passwordVaultFileStoreTestValidBytes(23);
      await file.writeAsBytes(current, flush: true);
      final recovery = File(
        '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery',
      );
      await recovery.writeAsBytes(previous, flush: true);
      final expectedCandidate = ToolboxPasswordVaultFileVersion.fromBytes(
        previous,
      );
      final expectedTarget = ToolboxPasswordVaultFileVersion.fromBytes(current);
      final bounded = createPureDartPasswordVaultFileStore(
        maxBytes: 1024,
        maxRecoveryScanBytes: previous.length + current.length - 1,
      );

      final promoted = await bounded.promoteAuthenticatedRecoveryCandidate(
        target: file,
        candidate: recovery,
        expectedCandidate: expectedCandidate,
        expectedTarget: expectedTarget,
        authenticator: passwordVaultFileStoreTestValidateVault,
        userAuthorized: true,
      );

      expect(promoted.matches(expectedCandidate), isTrue);
      expect(await file.readAsBytes(), previous);
      expect(await recovery.exists(), isFalse);
    },
  );
}

void _registerFailedCommitRestoresOnlyItsExactSourceAndPreservesSidecars(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'failed commit restores only its exact source and preserves sidecars',
    () async {
      final file = context.file;
      final store = context.store;
      final committed = passwordVaultFileStoreTestValidBytes(1);
      await file.writeAsBytes(committed, flush: true);
      final digest = sha256.convert(committed).toString();
      final fixedRecovery = File('${file.path}.recovery');
      final unrelatedPending = File(
        '${file.path}.44444444444444444444444444444444.pending',
      );
      await fixedRecovery.writeAsBytes(
        passwordVaultFileStoreTestValidBytes(9),
        flush: true,
      );
      await unrelatedPending.writeAsBytes(
        passwordVaultFileStoreTestValidBytes(8),
        flush: true,
      );
      final failingStore = createPureDartPasswordVaultFileStore(
        maxBytes: 1024,
        afterTargetRenameForTesting: (_) {
          throw StateError('simulated post-rename failure');
        },
      );

      await expectLater(
        failingStore.writeAtomically(
          file: file,
          bytes: passwordVaultFileStoreTestValidBytes(2),
          expectedSha256: digest,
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
      expect(
        await fixedRecovery.readAsBytes(),
        passwordVaultFileStoreTestValidBytes(9),
      );
      expect(
        await unrelatedPending.readAsBytes(),
        passwordVaultFileStoreTestValidBytes(8),
      );
      final candidates = await store.inspectRecoveryCandidates(file: file);
      expect(
        candidates
            .where(
              (candidate) =>
                  candidate.kind ==
                  ToolboxPasswordVaultRecoveryCandidateKind.failedCommit,
            )
            .length,
        1,
      );
      final failed = candidates.singleWhere(
        (candidate) =>
            candidate.kind ==
            ToolboxPasswordVaultRecoveryCandidateKind.failedCommit,
      );
      expect(
        await File(failed.path).readAsBytes(),
        passwordVaultFileStoreTestValidBytes(2),
      );
    },
  );
}

void _registerInventoryRecognizesOnlyCanonicalRandomSidecars(
  PasswordVaultFileStoreTestContext context,
) {
  test('inventory recognizes only canonical random sidecars', () async {
    final directory = context.directory;
    final file = context.file;
    final store = context.store;
    final recognized = <File>[
      File('${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery'),
      File('${file.path}.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.pending'),
      File('${file.path}.cccccccccccccccccccccccccccccccc.failed'),
    ];
    final ambiguous = <File>[
      File('${file.path}.recovery'),
      File('${file.path}.pending'),
      File('${file.path}.failed'),
      File('${file.path}.short.pending'),
      File('${file.path}.AAAAAAAA.pending'),
      File('${file.path}.deadbeef.pending'),
      File('${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pending'),
      File('${file.path}.deadbeef.extra.pending'),
      File('${file.path}.deadbeef.unknown'),
    ];
    for (final candidate in <File>[...recognized, ...ambiguous]) {
      await candidate.writeAsBytes(
        passwordVaultFileStoreTestValidBytes(4),
        flush: true,
      );
    }

    final candidates = await store.inspectRecoveryCandidates(file: file);
    expect(candidates, hasLength(recognized.length));
    final groups = await store.inspectRecoveryDirectory(directory: directory);
    expect(groups, hasLength(1));
    expect(groups.single.targetPath, file.path);
    expect(groups.single.candidates, hasLength(recognized.length));
    await store.recoverDirectory(
      directory: directory,
      validator: passwordVaultFileStoreTestValidateVault,
    );
    expect(await file.exists(), isFalse);
    for (final candidate in <File>[...recognized, ...ambiguous]) {
      expect(await candidate.exists(), isTrue);
    }
  });
}

void _registerInventoryReportsScanBudgetDegradation(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'inventory reports oversized target clusters without deleting them',
    () async {
      final file = context.file;
      final first = File(
        '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pending',
      );
      final second = File(
        '${file.path}.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.recovery',
      );
      await first.writeAsBytes(
        passwordVaultFileStoreTestLargeValidBytes(80, 31),
        flush: true,
      );
      await second.writeAsBytes(
        passwordVaultFileStoreTestLargeValidBytes(80, 32),
        flush: true,
      );
      final bounded = createPureDartPasswordVaultFileStore(
        maxBytes: 128,
        maxRecoveryScanBytes: 120,
      );

      final inventory = await bounded.inspectRecoveryDirectoryInventory(
        directory: context.directory,
      );

      expect(inventory.groups, isEmpty);
      expect(inventory.discoveredCandidateCount, 2);
      expect(inventory.skippedTargetCount, 1);
      expect(inventory.scanByteLimit, 120);
      expect(
        inventory.issues,
        contains(ToolboxPasswordVaultRecoveryInventoryIssue.scanByteLimit),
      );
      expect(await first.exists(), isTrue);
      expect(await second.exists(), isTrue);
    },
  );
}

void _registerStreamsTargetVersionsAndStaleCASObservesSameLengthChanges(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'streams target versions and stale CAS observes same-length changes',
    () async {
      final directory = context.directory;
      final file = context.file;
      final store = context.store;
      final first = passwordVaultFileStoreTestValidBytes(1);
      await file.writeAsBytes(first, flush: true);
      final firstVersion = await store.inspectTargetVersion(file);
      expect(firstVersion.length, first.length);
      expect(firstVersion.sha256Hex, sha256.convert(first).toString());

      final second = passwordVaultFileStoreTestValidBytes(2);
      await file.writeAsBytes(second, flush: true);
      final secondVersion = await store.inspectTargetVersion(file);
      expect(secondVersion.length, firstVersion.length);
      expect(secondVersion.sha256Hex, isNot(firstVersion.sha256Hex));
      await expectLater(
        store.writeAtomically(
          file: file,
          bytes: passwordVaultFileStoreTestValidBytes(3),
          expectedSha256: firstVersion.sha256Hex,
          validator: passwordVaultFileStoreTestValidateVault,
        ),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.conflict,
          ),
        ),
      );
      expect(await file.readAsBytes(), second);
      final missing = File(
        '${directory.path}${Platform.pathSeparator}missing.vspvault',
      );
      await expectLater(
        store.inspectTargetVersion(missing),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.conflict,
          ),
        ),
      );
      final oversized = File(
        '${directory.path}${Platform.pathSeparator}oversized.vspvault',
      );
      await oversized.writeAsBytes(Uint8List(1025), flush: true);
      await expectLater(
        store.inspectTargetVersion(oversized),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.corrupt,
          ),
        ),
      );
    },
  );
}

void _registerBoundsEveryFileStoreIOChunkTo64KiB(
  PasswordVaultFileStoreTestContext context,
) {
  test('bounds every file-store I/O chunk to 64 KiB', () async {
    final file = context.file;
    final observedChunks = <int>[];
    final streamingStore = createPureDartPasswordVaultFileStore(
      maxBytes: 512 * 1024,
      ioChunkObserverForTesting: observedChunks.add,
    );
    final first = passwordVaultFileStoreTestLargeValidBytes(192 * 1024, 1);
    final second = passwordVaultFileStoreTestLargeValidBytes(192 * 1024, 2);
    final created = await streamingStore.writeAtomically(
      file: file,
      bytes: first,
      expectedSha256: null,
      validator: passwordVaultFileStoreTestValidateLargeVault,
    );
    await streamingStore.writeAtomically(
      file: file,
      bytes: second,
      expectedSha256: created.sha256Hex,
      validator: passwordVaultFileStoreTestValidateLargeVault,
    );

    expect(observedChunks, isNotEmpty);
    expect(
      observedChunks.every(
        (length) =>
            length > 0 && length <= ToolboxPasswordVaultFileStore.ioChunkBytes,
      ),
      isTrue,
    );
    expect(await file.readAsBytes(), second);
  });
}

void _registerAuthenticationFailurePreservesRecovery(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'wrong recovery password remains retryable and never deletes either file',
    () async {
      final targetBytes = passwordVaultFileStoreTestValidBytes(1);
      final candidateBytes = passwordVaultFileStoreTestValidBytes(2);
      await context.file.writeAsBytes(targetBytes);
      final candidate = File(
        '${context.file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pending',
      );
      await candidate.writeAsBytes(candidateBytes);
      await expectLater(
        context.store.promoteAuthenticatedRecoveryCandidate(
          target: context.file,
          candidate: candidate,
          expectedCandidate: ToolboxPasswordVaultFileVersion.fromBytes(
            candidateBytes,
          ),
          expectedTarget: ToolboxPasswordVaultFileVersion.fromBytes(
            targetBytes,
          ),
          authenticator: (_) => throw const CryptoNativeException(
            operation: 'vault_unlock',
            code: 7,
          ),
          userAuthorized: true,
        ),
        throwsA(
          isA<CryptoNativeException>().having(
            (e) => e.isAuthenticationFailure,
            'authentication failure',
            isTrue,
          ),
        ),
      );
      expect(await candidate.readAsBytes(), candidateBytes);
      expect(await context.file.readAsBytes(), targetBytes);
    },
  );
}
