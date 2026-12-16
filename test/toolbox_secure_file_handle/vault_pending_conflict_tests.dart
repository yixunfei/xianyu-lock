import 'dependencies.dart';
import 'support.dart';

void registerSecureFileHandleVaultPendingConflictTests(
  SecureFileHandleVaultTestContext context,
) {
  _registerIndeterminateSourceDisplacementRestoresExactSourceAndStopsCommit(
    context,
  );
  _registerAuthenticatedRecoveryPromotionUsesCapturedNoReplaceMoves(context);
  _registerRecoveryPromotionConflictRestoresCapturedTargetExactly(context);
  _registerMobileDeleteUsesSHATargetAndMetadataSidecarCapturedUnlinks(context);
  _registerIndeterminateCapturedTargetUnlinkIsSurfacedWithoutRetry(context);
}

void _registerIndeterminateSourceDisplacementRestoresExactSourceAndStopsCommit(
  SecureFileHandleVaultTestContext context,
) {
  test(
    'indeterminate source displacement restores exact source and stops commit',
    () async {
      final target = context.target;
      const tokens = <String>[
        'cccccccccccccccccccccccccccccccc',
        'dddddddddddddddddddddddddddddddd',
      ];
      var tokenIndex = 0;
      final source = secureFileHandleTestValidBytes(71);
      await target.writeAsBytes(source, flush: true);
      final sourceVersion = ToolboxPasswordVaultFileVersion.fromBytes(source);
      final provider = SecureFileHandleTestRecordingProvider(
        capturedRenameOutcome:
            ToolboxSecureFileRenameOutcome.renamedIndeterminate,
      );
      final store = ToolboxPasswordVaultFileStore(
        maxBytes: 1024,
        secureFileHandleProviderForTesting: provider,
        sidecarTokenGeneratorForTesting: () => tokens[tokenIndex++],
      );

      await expectLater(
        store.writeAtomically(
          file: target,
          bytes: secureFileHandleTestValidBytes(72),
          expectedSha256: sourceVersion.sha256Hex,
          validator: secureFileHandleTestValidateSmallVault,
        ),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.writeFailed,
          ),
        ),
      );

      expect(await target.readAsBytes(), source);
      expect(provider.captureCalls, 2);
      expect(provider.capturedRenameCalls, 2);
      expect(provider.renameCalls, 0);
      expect(
        await File('${target.path}.${tokens[0]}.pending').exists(),
        isTrue,
      );
      expect(
        await File('${target.path}.${tokens[1]}.recovery').exists(),
        isFalse,
      );
    },
  );
}

void _registerAuthenticatedRecoveryPromotionUsesCapturedNoReplaceMoves(
  SecureFileHandleVaultTestContext context,
) {
  test(
    'authenticated recovery promotion uses captured no-replace moves',
    () async {
      final target = context.target;
      const failedToken = 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee';
      final source = secureFileHandleTestValidBytes(81);
      final recovered = secureFileHandleTestValidBytes(82);
      await target.writeAsBytes(source, flush: true);
      final candidate = File(
        '${target.path}.ffffffffffffffffffffffffffffffff.recovery',
      );
      await candidate.writeAsBytes(recovered, flush: true);
      final provider = SecureFileHandleTestRecordingProvider();
      final store = ToolboxPasswordVaultFileStore(
        maxBytes: 1024,
        secureFileHandleProviderForTesting: provider,
        sidecarTokenGeneratorForTesting: () => failedToken,
      );

      final promoted = await store.promoteAuthenticatedRecoveryCandidate(
        target: target,
        candidate: candidate,
        expectedCandidate: ToolboxPasswordVaultFileVersion.fromBytes(recovered),
        expectedTarget: ToolboxPasswordVaultFileVersion.fromBytes(source),
        authenticator: secureFileHandleTestValidateSmallVault,
        userAuthorized: true,
      );

      expect(
        promoted.matches(ToolboxPasswordVaultFileVersion.fromBytes(recovered)),
        isTrue,
      );
      expect(await target.readAsBytes(), recovered);
      expect(await candidate.exists(), isFalse);
      expect(
        await File('${target.path}.$failedToken.failed').readAsBytes(),
        source,
      );
      expect(provider.captureCalls, 2);
      expect(provider.capturedRenameCalls, 2);
    },
  );
}

void _registerRecoveryPromotionConflictRestoresCapturedTargetExactly(
  SecureFileHandleVaultTestContext context,
) {
  test(
    'recovery promotion conflict restores captured target exactly',
    () async {
      final target = context.target;
      const failedToken = '11111111111111111111111111111111';
      final source = secureFileHandleTestValidBytes(91);
      final recovered = secureFileHandleTestValidBytes(92);
      await target.writeAsBytes(source, flush: true);
      final candidate = File(
        '${target.path}.22222222222222222222222222222222.recovery',
      );
      await candidate.writeAsBytes(recovered, flush: true);
      final provider = SecureFileHandleTestRecordingProvider(
        capturedRenameConflictCall: 2,
      );
      final store = ToolboxPasswordVaultFileStore(
        maxBytes: 1024,
        secureFileHandleProviderForTesting: provider,
        sidecarTokenGeneratorForTesting: () => failedToken,
      );

      await expectLater(
        store.promoteAuthenticatedRecoveryCandidate(
          target: target,
          candidate: candidate,
          expectedCandidate: ToolboxPasswordVaultFileVersion.fromBytes(
            recovered,
          ),
          expectedTarget: ToolboxPasswordVaultFileVersion.fromBytes(source),
          authenticator: secureFileHandleTestValidateSmallVault,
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

      expect(await target.readAsBytes(), source);
      expect(await candidate.readAsBytes(), recovered);
      expect(
        await File('${target.path}.$failedToken.failed').exists(),
        isFalse,
      );
      expect(provider.captureCalls, 3);
      expect(provider.capturedRenameCalls, 3);
    },
  );
}

void _registerMobileDeleteUsesSHATargetAndMetadataSidecarCapturedUnlinks(
  SecureFileHandleVaultTestContext context,
) {
  test(
    'mobile delete uses SHA target and metadata sidecar captured unlinks',
    () async {
      final target = context.target;
      final source = secureFileHandleTestValidBytes(101);
      await target.writeAsBytes(source, flush: true);
      final recovery = File(
        '${target.path}.33333333333333333333333333333333.recovery',
      );
      final pending = File(
        '${target.path}.44444444444444444444444444444444.pending',
      );
      await recovery.writeAsBytes(
        secureFileHandleTestValidBytes(102),
        flush: true,
      );
      await pending.create();
      final provider = SecureFileHandleTestRecordingProvider();
      final store = ToolboxPasswordVaultFileStore(
        maxBytes: 1024,
        secureFileHandleProviderForTesting: provider,
      );
      final scope = await store.inspectDeleteScope(file: target);

      final result = await store.deleteWithCas(
        file: target,
        expectedScope: scope,
        validator: secureFileHandleTestValidateSmallVault,
      );

      expect(result.deletedCanonicalSidecarCount, 2);
      expect(await target.exists(), isFalse);
      expect(await recovery.exists(), isFalse);
      expect(await pending.exists(), isFalse);
      expect(provider.captureCalls, 1);
      expect(provider.metadataCaptureCalls, 2);
      expect(provider.capturedUnlinkCalls, 3);
      expect(provider.releaseCapturedCalls, 0);
    },
  );
}

void _registerIndeterminateCapturedTargetUnlinkIsSurfacedWithoutRetry(
  SecureFileHandleVaultTestContext context,
) {
  test(
    'indeterminate captured target unlink is surfaced without retry',
    () async {
      final target = context.target;
      await target.writeAsBytes(
        secureFileHandleTestValidBytes(111),
        flush: true,
      );
      final provider = SecureFileHandleTestRecordingProvider(
        capturedUnlinkOutcome:
            ToolboxSecureFileUnlinkOutcome.unlinkedIndeterminate,
      );
      final store = ToolboxPasswordVaultFileStore(
        maxBytes: 1024,
        secureFileHandleProviderForTesting: provider,
      );
      final scope = await store.inspectDeleteScope(file: target);

      await expectLater(
        store.deleteWithCas(
          file: target,
          expectedScope: scope,
          validator: secureFileHandleTestValidateSmallVault,
        ),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.writeFailed,
          ),
        ),
      );

      expect(await target.exists(), isFalse);
      expect(provider.capturedUnlinkCalls, 1);
      expect(provider.releaseCapturedCalls, 0);
    },
  );
}
