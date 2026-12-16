import 'dependencies.dart';
import 'support.dart';

void registerSecureFileHandleVaultPendingWriteTests(
  SecureFileHandleVaultTestContext context,
) {
  _registerSupportedPlatformCapabilityFailureNeverFallsBackToDartReopen(
    context,
  );
  _registerUnexpectedCapabilityFailureIsMappedAndRetried(context);
  _registerSupportedStoreRetriesNativeConflictWithoutDartPathFallback(context);
  _registerFinalizedNativeBytesAreInspectedAfterRename(context);
  _registerEmptyNativeFailureAbortsAndRemovesTheExactPendingLeaf(context);
  _registerPartialNativeFailureFsyncsAndPreservesTheOwnedSidecar(context);
  _registerIndeterminateNativeRenameQuarantinesTheCommittedCandidate(context);
  _registerNativeNoReplaceConflictRestoresTheExactDisplacedSource(context);
  _registerChangedSourceIsRejectedByNativeCaptureBeforeDisplacement(context);
}

void _registerUnexpectedCapabilityFailureIsMappedAndRetried(
  SecureFileHandleVaultTestContext context,
) {
  test('unexpected capability failure is mapped and retried', () async {
    final target = context.target;
    final provider = SecureFileHandleTestRecordingProvider(
      unexpectedSupportFailures: 1,
    );
    final store = ToolboxPasswordVaultFileStore(
      maxBytes: 1024,
      secureFileHandleProviderForTesting: provider,
    );

    await expectLater(
      store.writeAtomically(
        file: target,
        bytes: secureFileHandleTestValidBytes(15),
        expectedSha256: null,
        validator: secureFileHandleTestValidateSmallVault,
      ),
      throwsA(
        isA<ToolboxPasswordVaultFileStoreException>().having(
          (error) => error.code,
          'code',
          ToolboxPasswordVaultFileStoreError.unavailable,
        ),
      ),
    );

    final bytes = secureFileHandleTestValidBytes(16);
    await store.writeAtomically(
      file: target,
      bytes: bytes,
      expectedSha256: null,
      validator: secureFileHandleTestValidateSmallVault,
    );

    expect(provider.supportCalls, 2);
    expect(await target.readAsBytes(), bytes);
  });
}

void _registerFinalizedNativeBytesAreInspectedAfterRename(
  SecureFileHandleVaultTestContext context,
) {
  test(
    'finalized native bytes are inspected after no-replace rename',
    () async {
      final target = context.target;
      final bytes = secureFileHandleTestValidBytes(37);
      final provider = SecureFileHandleTestRecordingProvider(
        hideFinalizedPathUntilRename: true,
      );
      final store = ToolboxPasswordVaultFileStore(
        maxBytes: 1024,
        secureFileHandleProviderForTesting: provider,
      );

      final result = await store.writeAtomically(
        file: target,
        bytes: bytes,
        expectedSha256: null,
        validator: secureFileHandleTestValidateSmallVault,
      );

      expect(result.length, bytes.length);
      expect(await target.readAsBytes(), bytes);
      expect(provider.renameCalls, 1);
    },
  );
}

void _registerSupportedPlatformCapabilityFailureNeverFallsBackToDartReopen(
  SecureFileHandleVaultTestContext context,
) {
  test(
    'supported-platform capability failure never falls back to Dart reopen',
    () async {
      final target = context.target;
      const token = '00000000000000000000000000000000';
      final provider = SecureFileHandleTestRecordingProvider(failSupport: true);
      final store = ToolboxPasswordVaultFileStore(
        maxBytes: 1024,
        secureFileHandleProviderForTesting: provider,
        sidecarTokenGeneratorForTesting: () => token,
      );

      await expectLater(
        store.writeAtomically(
          file: target,
          bytes: secureFileHandleTestValidBytes(16),
          expectedSha256: null,
          validator: secureFileHandleTestValidateSmallVault,
        ),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.unavailable,
          ),
        ),
      );

      expect(provider.supportCalls, 1);
      expect(provider.createPaths, isEmpty);
      expect(await target.exists(), isFalse);
      expect(await File('${target.path}.$token.pending').exists(), isFalse);
    },
  );
}

void _registerSupportedStoreRetriesNativeConflictWithoutDartPathFallback(
  SecureFileHandleVaultTestContext context,
) {
  test(
    'supported store retries native conflict without Dart path fallback',
    () async {
      final target = context.target;
      const tokens = <String>[
        '11111111111111111111111111111111',
        '22222222222222222222222222222222',
      ];
      var tokenIndex = 0;
      final provider = SecureFileHandleTestRecordingProvider(conflicts: 1);
      final store = ToolboxPasswordVaultFileStore(
        maxBytes: 128 * 1024,
        secureFileHandleProviderForTesting: provider,
        sidecarTokenGeneratorForTesting: () => tokens[tokenIndex++],
      );
      final bytes = secureFileHandleTestLargeValidBytes(64 * 1024 + 37, 17);

      final result = await store.writeAtomically(
        file: target,
        bytes: bytes,
        expectedSha256: null,
        validator: secureFileHandleTestValidateLargeVault,
      );

      expect(result.length, bytes.length);
      expect(await target.readAsBytes(), bytes);
      expect(provider.supportCalls, 1);
      expect(
        provider.createPaths,
        <String>[
          '${target.path}.${tokens[0]}.pending',
          '${target.path}.${tokens[1]}.pending',
        ].map((value) => File(value).absolute.path),
      );
      expect(provider.writers, hasLength(1));
      expect(
        provider.writers.single.chunkLengths,
        everyElement(
          inInclusiveRange(
            1,
            ToolboxPlatformSecureFileHandleProvider.maximumChunkBytes,
          ),
        ),
      );
      expect(provider.writers.single.chunkLengths, <int>[64 * 1024, 37]);
      expect(provider.writers.single.finalizedLengths, <int>[bytes.length]);
      expect(provider.renameCalls, 1);
      expect(provider.releaseCalls, 0);
      expect(provider.writers.single.finalizedIdentityConsumed, isTrue);
      expect(provider.writers.single.aborted, isFalse);
      expect(
        provider.writers.single.borrowedChunks,
        everyElement(everyElement(0)),
        reason: 'Every store-owned channel chunk must be wiped after await.',
      );
    },
  );
}

void _registerEmptyNativeFailureAbortsAndRemovesTheExactPendingLeaf(
  SecureFileHandleVaultTestContext context,
) {
  test(
    'empty native failure aborts and removes the exact pending leaf',
    () async {
      final target = context.target;
      const token = '33333333333333333333333333333333';
      final provider = SecureFileHandleTestRecordingProvider(failWriteCall: 1);
      final store = ToolboxPasswordVaultFileStore(
        maxBytes: 1024,
        secureFileHandleProviderForTesting: provider,
        sidecarTokenGeneratorForTesting: () => token,
      );

      await expectLater(
        store.writeAtomically(
          file: target,
          bytes: secureFileHandleTestValidBytes(21),
          expectedSha256: null,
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

      final writer = provider.writers.single;
      expect(writer.offset, 0);
      expect(writer.aborted, isTrue);
      expect(writer.finalizedLengths, isEmpty);
      expect(await File(writer.absolutePath).exists(), isFalse);
      expect(await target.exists(), isFalse);
    },
  );
}

void _registerPartialNativeFailureFsyncsAndPreservesTheOwnedSidecar(
  SecureFileHandleVaultTestContext context,
) {
  test(
    'partial native failure fsyncs and preserves the owned sidecar',
    () async {
      final target = context.target;
      const token = '44444444444444444444444444444444';
      final provider = SecureFileHandleTestRecordingProvider(failWriteCall: 2);
      final store = ToolboxPasswordVaultFileStore(
        maxBytes: 128 * 1024,
        secureFileHandleProviderForTesting: provider,
        sidecarTokenGeneratorForTesting: () => token,
      );
      final bytes = secureFileHandleTestLargeValidBytes(64 * 1024 + 9, 31);

      await expectLater(
        store.writeAtomically(
          file: target,
          bytes: bytes,
          expectedSha256: null,
          validator: secureFileHandleTestValidateLargeVault,
        ),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.writeFailed,
          ),
        ),
      );

      final writer = provider.writers.single;
      expect(writer.offset, 64 * 1024);
      expect(writer.finalizedLengths, <int>[64 * 1024]);
      expect(writer.aborted, isFalse);
      expect(provider.renameCalls, 0);
      expect(provider.releaseCalls, 1);
      final partial = File(writer.absolutePath);
      expect(await partial.exists(), isTrue);
      expect(await partial.length(), 64 * 1024);
      expect(await partial.readAsBytes(), bytes.sublist(0, 64 * 1024));
      expect(await target.exists(), isFalse);
    },
  );
}

void _registerIndeterminateNativeRenameQuarantinesTheCommittedCandidate(
  SecureFileHandleVaultTestContext context,
) {
  test(
    'indeterminate native rename quarantines the committed candidate',
    () async {
      final target = context.target;
      const tokens = <String>[
        '66666666666666666666666666666666',
        '77777777777777777777777777777777',
      ];
      var tokenIndex = 0;
      final provider = SecureFileHandleTestRecordingProvider(
        renameOutcome: ToolboxSecureFileRenameOutcome.renamedIndeterminate,
      );
      final store = ToolboxPasswordVaultFileStore(
        maxBytes: 1024,
        secureFileHandleProviderForTesting: provider,
        sidecarTokenGeneratorForTesting: () => tokens[tokenIndex++],
      );
      final bytes = secureFileHandleTestValidBytes(41);

      await expectLater(
        store.writeAtomically(
          file: target,
          bytes: bytes,
          expectedSha256: null,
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

      expect(provider.renameCalls, 1);
      expect(await target.exists(), isFalse);
      final failed = File('${target.path}.${tokens[1]}.failed');
      expect(await failed.readAsBytes(), bytes);
    },
  );
}

void _registerNativeNoReplaceConflictRestoresTheExactDisplacedSource(
  SecureFileHandleVaultTestContext context,
) {
  test(
    'native no-replace conflict restores the exact displaced source',
    () async {
      final target = context.target;
      const tokens = <String>[
        '88888888888888888888888888888888',
        '99999999999999999999999999999999',
      ];
      var tokenIndex = 0;
      final source = secureFileHandleTestValidBytes(51);
      await target.writeAsBytes(source, flush: true);
      final sourceVersion = ToolboxPasswordVaultFileVersion.fromBytes(source);
      final provider = SecureFileHandleTestRecordingProvider(
        renameConflict: true,
      );
      final store = ToolboxPasswordVaultFileStore(
        maxBytes: 1024,
        secureFileHandleProviderForTesting: provider,
        sidecarTokenGeneratorForTesting: () => tokens[tokenIndex++],
      );

      await expectLater(
        store.writeAtomically(
          file: target,
          bytes: secureFileHandleTestValidBytes(52),
          expectedSha256: sourceVersion.sha256Hex,
          validator: secureFileHandleTestValidateSmallVault,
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
      expect(provider.renameCalls, 0);
      expect(provider.releaseCalls, 1);
      expect(
        await File('${target.path}.${tokens[0]}.pending').exists(),
        isTrue,
      );
    },
  );
}

void _registerChangedSourceIsRejectedByNativeCaptureBeforeDisplacement(
  SecureFileHandleVaultTestContext context,
) {
  test(
    'changed source is rejected by native capture before displacement',
    () async {
      final target = context.target;
      const tokens = <String>[
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      ];
      var tokenIndex = 0;
      final source = secureFileHandleTestValidBytes(61);
      final changed = secureFileHandleTestValidBytes(62);
      expect(changed.length, source.length);
      await target.writeAsBytes(source, flush: true);
      final sourceVersion = ToolboxPasswordVaultFileVersion.fromBytes(source);
      final provider = SecureFileHandleTestRecordingProvider();
      final store = ToolboxPasswordVaultFileStore(
        maxBytes: 1024,
        secureFileHandleProviderForTesting: provider,
        sidecarTokenGeneratorForTesting: () => tokens[tokenIndex++],
        beforeTargetRenameForTesting: (_) async {
          await target.writeAsBytes(changed, flush: true);
        },
      );

      await expectLater(
        store.writeAtomically(
          file: target,
          bytes: secureFileHandleTestValidBytes(63),
          expectedSha256: sourceVersion.sha256Hex,
          validator: secureFileHandleTestValidateSmallVault,
        ),
        throwsA(
          isA<ToolboxPasswordVaultFileStoreException>().having(
            (error) => error.code,
            'code',
            ToolboxPasswordVaultFileStoreError.conflict,
          ),
        ),
      );

      expect(await target.readAsBytes(), changed);
      expect(provider.captureCalls, 0);
      expect(provider.capturedRenameCalls, 0);
      expect(provider.renameCalls, 0);
      expect(
        await File('${target.path}.${tokens[0]}.pending').exists(),
        isTrue,
      );
    },
  );
}
