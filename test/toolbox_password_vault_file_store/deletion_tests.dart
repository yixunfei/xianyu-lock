import 'dependencies.dart';
import 'support.dart';

void registerPasswordVaultFileStoreDeletionTests(
  PasswordVaultFileStoreTestContext context,
) {
  _registerRepeatedCancellationKeepsWritesAvailableAndAllowsBatchPurge(context);
  _registerCandidatePurgeRejectsStaleNoncanonicalAndUnauthorizedInput(context);
  _registerCandidatePurgeRequiresCandidateAuthentication(context);
  _registerBatchPurgeRequiresAuthorizationAndRechecksTargetAfterAuthentication(
    context,
  );
  _registerBatchPurgeFailureAtEverySidecarIndexPreservesTarget(context);
  _registerBatchPurgeSerializesWithAConcurrentWriteWithoutDeadlock(context);
  _registerBatchPurgeSerializesWithRecoveryPromotionWithoutDeadlock(context);
  _registerTargetCASIsRecheckedAfterDeletionAuthentication(context);
  _registerASidecarDeletionFailureAlwaysPreservesTheTarget(context);
}

void _registerCandidatePurgeRequiresCandidateAuthentication(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'candidate purge authenticates the exact candidate before deletion',
    () async {
      final file = context.file;
      final committed = passwordVaultFileStoreTestValidBytes(70);
      final candidateBytes = passwordVaultFileStoreTestValidBytes(71);
      await file.writeAsBytes(committed, flush: true);
      final candidate = File(
        '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery',
      );
      await candidate.writeAsBytes(candidateBytes, flush: true);

      await expectLater(
        context.store.purgeRecoveryCandidate(
          target: file,
          candidate: candidate,
          expectedCandidate: ToolboxPasswordVaultFileVersion.fromBytes(
            candidateBytes,
          ),
          expectedTarget: ToolboxPasswordVaultFileVersion.fromBytes(committed),
          authenticator: (_) => throw const FormatException('wrong credential'),
          userAuthorized: true,
        ),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.corrupt,
          ),
        ),
      );

      expect(await candidate.readAsBytes(), candidateBytes);
      expect(await file.readAsBytes(), committed);
    },
  );
}

void _registerRepeatedCancellationKeepsWritesAvailableAndAllowsBatchPurge(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'repeated cancellation keeps writes available and allows batch purge',
    () async {
      final file = context.file;
      const tokens = <String>[
        '11111111111111111111111111111111',
        '22222222222222222222222222222222',
        '33333333333333333333333333333333',
        '44444444444444444444444444444444',
        '55555555555555555555555555555555',
        '66666666666666666666666666666666',
        '77777777777777777777777777777777',
      ];
      var tokenIndex = 0;
      final bounded = createPureDartPasswordVaultFileStore(
        maxBytes: 1024,
        maxRecoveryScanBytes: 19,
        sidecarTokenGeneratorForTesting: () => tokens[tokenIndex++],
      );
      final committed = passwordVaultFileStoreTestValidBytes(60);
      await file.writeAsBytes(committed, flush: true);
      final targetVersion = ToolboxPasswordVaultFileVersion.fromBytes(
        committed,
      );

      for (var attempt = 0; attempt < 3; attempt += 1) {
        var cancellationProbes = 0;
        await expectLater(
          bounded.writeAtomically(
            file: file,
            bytes: passwordVaultFileStoreTestValidBytes(61 + attempt),
            expectedSha256: targetVersion.sha256Hex,
            validator: passwordVaultFileStoreTestValidateVault,
            isCancelled: () => ++cancellationProbes == 2,
          ),
          throwsA(
            isA<ToolboxPasswordVaultFileStoreException>().having(
              (error) => error.code,
              'code',
              ToolboxPasswordVaultFileStoreError.writeFailed,
            ),
          ),
        );
        expect(cancellationProbes, 2);
        expect(await file.readAsBytes(), committed);
      }
      final staleScope = await bounded.inspectDeleteScope(file: file);
      expect(staleScope.canonicalSidecarCount, 3);
      expect(staleScope.canonicalSidecarBytes, 12);
      expect(tokenIndex, 3);

      final updated = await bounded.writeAtomically(
        file: file,
        bytes: passwordVaultFileStoreTestValidBytes(64),
        expectedSha256: targetVersion.sha256Hex,
        validator: passwordVaultFileStoreTestValidateVault,
      );
      expect(updated.previousSha256Hex, targetVersion.sha256Hex);
      expect(tokenIndex, 5);

      final fullScope = await bounded.inspectDeleteScope(file: file);
      expect(fullScope.canonicalSidecarCount, 3);
      expect(fullScope.canonicalSidecarBytes, 12);

      final purged = await bounded.purgeRecoverySidecarsWithCas(
        file: file,
        expectedScope: fullScope,
        validator: passwordVaultFileStoreTestValidateVault,
        userAuthorized: true,
      );
      expect(purged.deletedCanonicalSidecarCount, 3);
      expect(purged.deletedCanonicalSidecarBytes, 12);
      expect(purged.complete, isTrue);
      expect(
        await file.readAsBytes(),
        passwordVaultFileStoreTestValidBytes(64),
      );

      final finalWrite = await bounded.writeAtomically(
        file: file,
        bytes: passwordVaultFileStoreTestValidBytes(65),
        expectedSha256: updated.sha256Hex,
        validator: passwordVaultFileStoreTestValidateVault,
      );
      expect(finalWrite.previousSha256Hex, updated.sha256Hex);
      expect(
        await file.readAsBytes(),
        passwordVaultFileStoreTestValidBytes(65),
      );
      expect(tokenIndex, 7);
    },
  );
}

void _registerCandidatePurgeRejectsStaleNoncanonicalAndUnauthorizedInput(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'candidate purge rejects stale, noncanonical, and unauthorized input',
    () async {
      final file = context.file;
      final store = context.store;
      final committed = passwordVaultFileStoreTestValidBytes(28);
      final candidateBytes = passwordVaultFileStoreTestValidBytes(29);
      await file.writeAsBytes(committed, flush: true);
      final candidate = File(
        '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pending',
      );
      await candidate.writeAsBytes(candidateBytes, flush: true);
      final targetVersion = ToolboxPasswordVaultFileVersion.fromBytes(
        committed,
      );
      final candidateVersion = ToolboxPasswordVaultFileVersion.fromBytes(
        candidateBytes,
      );

      for (final invocation
          in <Future<ToolboxPasswordVaultRecoveryPurgeResult> Function()>[
            () => store.purgeRecoveryCandidate(
              target: file,
              candidate: candidate,
              expectedCandidate: candidateVersion,
              expectedTarget: targetVersion,
              authenticator: passwordVaultFileStoreTestValidateVault,
              userAuthorized: false,
            ),
            () => store.purgeRecoveryCandidate(
              target: file,
              candidate: File('${file.path}.untrusted.pending'),
              expectedCandidate: candidateVersion,
              expectedTarget: targetVersion,
              authenticator: passwordVaultFileStoreTestValidateVault,
              userAuthorized: true,
            ),
            () => store.purgeRecoveryCandidate(
              target: file,
              candidate: candidate,
              expectedCandidate: ToolboxPasswordVaultFileVersion.fromBytes(
                passwordVaultFileStoreTestValidBytes(30),
              ),
              expectedTarget: targetVersion,
              authenticator: passwordVaultFileStoreTestValidateVault,
              userAuthorized: true,
            ),
          ]) {
        await expectLater(
          invocation(),
          throwsA(isA<ToolboxPasswordVaultFileStoreException>()),
        );
        expect(await candidate.readAsBytes(), candidateBytes);
        expect(await file.readAsBytes(), committed);
      }
    },
  );
}

void
_registerBatchPurgeRequiresAuthorizationAndRechecksTargetAfterAuthentication(
  PasswordVaultFileStoreTestContext context,
) {
  test('batch purge requires authorization and rechecks target after authentication', () async {
    final file = context.file;
    final store = context.store;
    final committed = passwordVaultFileStoreTestValidBytes(30);
    final replacement = passwordVaultFileStoreTestValidBytes(31);
    await file.writeAsBytes(committed, flush: true);
    final sidecar = File(
      '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery',
    );
    await sidecar.writeAsBytes(
      passwordVaultFileStoreTestValidBytes(32),
      flush: true,
    );
    final purgeScope = await store.inspectDeleteScope(file: file);

    await expectLater(
      store.purgeRecoverySidecarsWithCas(
        file: file,
        expectedScope: purgeScope,
        validator: passwordVaultFileStoreTestValidateVault,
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
    expect(await file.readAsBytes(), committed);
    expect(await sidecar.exists(), isTrue);

    final lateSidecar = File(
      '${file.path}.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.pending',
    );
    await lateSidecar.writeAsBytes(
      passwordVaultFileStoreTestValidBytes(33),
      flush: true,
    );
    await expectLater(
      store.purgeRecoverySidecarsWithCas(
        file: file,
        expectedScope: purgeScope,
        validator: passwordVaultFileStoreTestValidateVault,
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
    expect(await file.readAsBytes(), committed);
    expect(await sidecar.exists(), isTrue);
    expect(await lateSidecar.exists(), isTrue);
    await lateSidecar.delete();

    final racingStore = createPureDartPasswordVaultFileStore(
      maxBytes: 1024,
      afterSidecarPurgeAuthenticationForTesting: (target) async {
        await target.writeAsBytes(replacement, flush: true);
      },
    );
    await expectLater(
      racingStore.purgeRecoverySidecarsWithCas(
        file: file,
        expectedScope: purgeScope,
        validator: passwordVaultFileStoreTestValidateVault,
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
    expect(await sidecar.exists(), isTrue);
  });
}

void _registerBatchPurgeFailureAtEverySidecarIndexPreservesTarget(
  PasswordVaultFileStoreTestContext context,
) {
  test('batch purge failure at every sidecar index preserves target', () async {
    final directory = context.directory;
    for (var failureIndex = 0; failureIndex < 3; failureIndex += 1) {
      final caseDirectory = Directory(
        '${directory.path}${Platform.pathSeparator}'
        'purge_failure_$failureIndex',
      );
      await caseDirectory.create();
      final target = File(
        '${caseDirectory.path}${Platform.pathSeparator}vault.vspvault',
      );
      final committed = passwordVaultFileStoreTestValidBytes(33 + failureIndex);
      await target.writeAsBytes(committed, flush: true);
      final sidecars = <File>[
        File('${target.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pending'),
        File('${target.path}.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.recovery'),
        File('${target.path}.cccccccccccccccccccccccccccccccc.failed'),
      ];
      for (final sidecar in sidecars) {
        await sidecar.writeAsBytes(
          passwordVaultFileStoreTestValidBytes(36),
          flush: true,
        );
      }
      final failingStore = createPureDartPasswordVaultFileStore(
        maxBytes: 1024,
        beforeSidecarDeleteForTesting: (_, index) {
          if (index == failureIndex) {
            throw StateError('injected batch purge failure');
          }
        },
      );
      final purgeScope = await failingStore.inspectDeleteScope(file: target);

      await expectLater(
        failingStore.purgeRecoverySidecarsWithCas(
          file: target,
          expectedScope: purgeScope,
          validator: passwordVaultFileStoreTestValidateVault,
          userAuthorized: true,
        ),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.writeFailed,
          ),
        ),
      );
      expect(await target.readAsBytes(), committed);
      for (var index = 0; index < sidecars.length; index += 1) {
        expect(await sidecars[index].exists(), index >= failureIndex);
      }
    }
  });
}

void _registerBatchPurgeSerializesWithAConcurrentWriteWithoutDeadlock(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'batch purge serializes with a concurrent write without deadlock',
    () async {
      final file = context.file;
      final store = context.store;
      final committed = passwordVaultFileStoreTestValidBytes(37);
      final updated = passwordVaultFileStoreTestValidBytes(38);
      await file.writeAsBytes(committed, flush: true);
      final sidecar = File(
        '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pending',
      );
      await sidecar.writeAsBytes(
        passwordVaultFileStoreTestValidBytes(39),
        flush: true,
      );
      final scope = await store.inspectDeleteScope(file: file);
      final purgeHasDirectoryLock = Completer<void>();
      final releasePurge = Completer<void>();
      final purgeStore = createPureDartPasswordVaultFileStore(
        maxBytes: 1024,
        afterSidecarPurgeDirectoryLockForTesting: (_) async {
          purgeHasDirectoryLock.complete();
          await releasePurge.future;
        },
      );
      final purgeFuture = purgeStore.purgeRecoverySidecarsWithCas(
        file: file,
        expectedScope: scope,
        validator: passwordVaultFileStoreTestValidateVault,
        userAuthorized: true,
      );
      await purgeHasDirectoryLock.future.timeout(const Duration(seconds: 5));

      final writeFuture = store.writeAtomically(
        file: file,
        bytes: updated,
        expectedSha256: scope.targetVersion.sha256Hex,
        validator: passwordVaultFileStoreTestValidateVault,
      );
      await Future<void>.delayed(const Duration(milliseconds: 30));
      releasePurge.complete();

      final purged = await purgeFuture.timeout(const Duration(seconds: 5));
      final written = await writeFuture.timeout(const Duration(seconds: 5));
      expect(purged.deletedCanonicalSidecarCount, 1);
      expect(written.previousSha256Hex, scope.targetVersion.sha256Hex);
      expect(await file.readAsBytes(), updated);
    },
    timeout: const Timeout(Duration(minutes: 1)),
  );
}

void _registerBatchPurgeSerializesWithRecoveryPromotionWithoutDeadlock(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'batch purge serializes with recovery promotion without deadlock',
    () async {
      final file = context.file;
      final store = context.store;
      final committed = passwordVaultFileStoreTestValidBytes(40);
      final candidateBytes = passwordVaultFileStoreTestValidBytes(41);
      await file.writeAsBytes(committed, flush: true);
      final candidate = File(
        '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery',
      );
      await candidate.writeAsBytes(candidateBytes, flush: true);
      final scope = await store.inspectDeleteScope(file: file);
      final purgeHasDirectoryLock = Completer<void>();
      final releasePurge = Completer<void>();
      final purgeStore = createPureDartPasswordVaultFileStore(
        maxBytes: 1024,
        afterSidecarPurgeDirectoryLockForTesting: (_) async {
          purgeHasDirectoryLock.complete();
          await releasePurge.future;
        },
      );
      final purgeFuture = purgeStore.purgeRecoverySidecarsWithCas(
        file: file,
        expectedScope: scope,
        validator: passwordVaultFileStoreTestValidateVault,
        userAuthorized: true,
      );
      await purgeHasDirectoryLock.future.timeout(const Duration(seconds: 5));

      final promotionAuthenticated = Completer<void>();
      final allowPromotionAuthentication = Completer<void>();
      final promotionFuture = store.promoteAuthenticatedRecoveryCandidate(
        target: file,
        candidate: candidate,
        expectedCandidate: ToolboxPasswordVaultFileVersion.fromBytes(
          candidateBytes,
        ),
        expectedTarget: scope.targetVersion,
        authenticator: (bytes) async {
          passwordVaultFileStoreTestValidateVault(bytes);
          promotionAuthenticated.complete();
          await allowPromotionAuthentication.future;
        },
        userAuthorized: true,
      );
      final promotionCheck = expectLater(
        promotionFuture.timeout(const Duration(seconds: 5)),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.conflict,
          ),
        ),
      );
      await promotionAuthenticated.future.timeout(const Duration(seconds: 5));
      allowPromotionAuthentication.complete();
      await Future<void>.delayed(const Duration(milliseconds: 30));
      releasePurge.complete();

      final purged = await purgeFuture.timeout(const Duration(seconds: 5));
      await promotionCheck;
      expect(purged.deletedCanonicalSidecarCount, 1);
      expect(await file.readAsBytes(), committed);
      expect(await candidate.exists(), isFalse);
    },
    timeout: const Timeout(Duration(minutes: 1)),
  );
}

void _registerTargetCASIsRecheckedAfterDeletionAuthentication(
  PasswordVaultFileStoreTestContext context,
) {
  test('target CAS is rechecked after deletion authentication', () async {
    final file = context.file;
    final committed = passwordVaultFileStoreTestValidBytes(31);
    final replacement = passwordVaultFileStoreTestValidBytes(32);
    await file.writeAsBytes(committed, flush: true);
    final sidecar = File(
      '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery',
    );
    await sidecar.writeAsBytes(
      passwordVaultFileStoreTestValidBytes(33),
      flush: true,
    );
    final racingStore = createPureDartPasswordVaultFileStore(
      maxBytes: 1024,
      afterDeleteAuthenticationForTesting: (target) async {
        await target.writeAsBytes(replacement, flush: true);
      },
    );
    final scope = await racingStore.inspectDeleteScope(file: file);

    await expectLater(
      racingStore.deleteWithCas(
        file: file,
        expectedScope: scope,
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
    expect(await file.readAsBytes(), replacement);
    expect(await sidecar.exists(), isTrue);
  });
}

void _registerASidecarDeletionFailureAlwaysPreservesTheTarget(
  PasswordVaultFileStoreTestContext context,
) {
  test('a sidecar deletion failure always preserves the target', () async {
    final directory = context.directory;
    for (var failureIndex = 0; failureIndex < 3; failureIndex += 1) {
      final caseDirectory = Directory(
        '${directory.path}${Platform.pathSeparator}failure_$failureIndex',
      );
      await caseDirectory.create();
      final target = File(
        '${caseDirectory.path}${Platform.pathSeparator}vault.vspvault',
      );
      final committed = passwordVaultFileStoreTestValidBytes(40 + failureIndex);
      await target.writeAsBytes(committed, flush: true);
      final sidecars = <File>[
        File('${target.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pending'),
        File('${target.path}.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.recovery'),
        File('${target.path}.cccccccccccccccccccccccccccccccc.failed'),
      ];
      for (final sidecar in sidecars) {
        await sidecar.writeAsBytes(
          passwordVaultFileStoreTestValidBytes(50),
          flush: true,
        );
      }
      final failingStore = createPureDartPasswordVaultFileStore(
        maxBytes: 1024,
        beforeSidecarDeleteForTesting: (_, index) {
          if (index == failureIndex) {
            throw StateError('injected sidecar deletion failure');
          }
        },
      );
      final deleteScope = await failingStore.inspectDeleteScope(file: target);

      await expectLater(
        failingStore.deleteWithCas(
          file: target,
          expectedScope: deleteScope,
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
      expect(await target.readAsBytes(), committed);
      for (var index = 0; index < sidecars.length; index += 1) {
        expect(await sidecars[index].exists(), index >= failureIndex);
      }
    }
  });
}
