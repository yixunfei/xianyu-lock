import 'dependencies.dart';
import 'support.dart';

void registerSecureFileHandleVaultPurgeLeaseTests(
  SecureFileHandleVaultTestContext context,
) {
  _registerCapturedSidecarConflictPreservesAuthenticatedTarget(context);
  _registerMobileBulkSidecarPurgeRetainsExactTarget(context);
  _registerMobileSingleCandidatePurgeUsesExactSHACapture(context);
}

void _registerCapturedSidecarConflictPreservesAuthenticatedTarget(
  SecureFileHandleVaultTestContext context,
) {
  test('captured sidecar conflict preserves authenticated target', () async {
    final target = context.target;
    final source = secureFileHandleTestValidBytes(121);
    await target.writeAsBytes(source, flush: true);
    final recovery = File(
      '${target.path}.55555555555555555555555555555555.recovery',
    );
    await recovery.writeAsBytes(
      secureFileHandleTestValidBytes(122),
      flush: true,
    );
    final provider = SecureFileHandleTestRecordingProvider(
      capturedUnlinkConflictCall: 1,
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
          ToolboxPasswordVaultFileStoreError.conflict,
        ),
      ),
    );

    expect(await target.readAsBytes(), source);
    expect(await recovery.exists(), isTrue);
    expect(provider.captureCalls, 1);
    expect(provider.metadataCaptureCalls, 1);
    expect(provider.capturedUnlinkCalls, 1);
    expect(provider.releaseCapturedCalls, 1);
  });
}

void _registerMobileBulkSidecarPurgeRetainsExactTarget(
  SecureFileHandleVaultTestContext context,
) {
  test('mobile bulk sidecar purge retains exact target', () async {
    final target = context.target;
    final source = secureFileHandleTestValidBytes(131);
    await target.writeAsBytes(source, flush: true);
    final recovery = File(
      '${target.path}.66666666666666666666666666666666.failed',
    );
    await recovery.writeAsBytes(
      secureFileHandleTestValidBytes(132),
      flush: true,
    );
    final provider = SecureFileHandleTestRecordingProvider();
    final store = ToolboxPasswordVaultFileStore(
      maxBytes: 1024,
      secureFileHandleProviderForTesting: provider,
    );
    final scope = await store.inspectDeleteScope(file: target);

    final result = await store.purgeRecoverySidecarsWithCas(
      file: target,
      expectedScope: scope,
      validator: secureFileHandleTestValidateSmallVault,
      userAuthorized: true,
    );

    expect(result.complete, isTrue);
    expect(result.deletedCanonicalSidecarCount, 1);
    expect(await target.readAsBytes(), source);
    expect(await recovery.exists(), isFalse);
    expect(provider.captureCalls, 0);
    expect(provider.metadataCaptureCalls, 1);
    expect(provider.capturedUnlinkCalls, 1);
  });
}

void _registerMobileSingleCandidatePurgeUsesExactSHACapture(
  SecureFileHandleVaultTestContext context,
) {
  test('mobile single candidate purge uses exact SHA capture', () async {
    final target = context.target;
    final source = secureFileHandleTestValidBytes(141);
    final recoveryBytes = secureFileHandleTestValidBytes(142);
    await target.writeAsBytes(source, flush: true);
    final recovery = File(
      '${target.path}.77777777777777777777777777777777.recovery',
    );
    await recovery.writeAsBytes(recoveryBytes, flush: true);
    final provider = SecureFileHandleTestRecordingProvider();
    final store = ToolboxPasswordVaultFileStore(
      maxBytes: 1024,
      secureFileHandleProviderForTesting: provider,
    );

    final result = await store.purgeRecoveryCandidate(
      target: target,
      candidate: recovery,
      expectedCandidate: ToolboxPasswordVaultFileVersion.fromBytes(
        recoveryBytes,
      ),
      expectedTarget: ToolboxPasswordVaultFileVersion.fromBytes(source),
      authenticator: secureFileHandleTestValidateSmallVault,
      userAuthorized: true,
    );

    expect(result.kind, ToolboxPasswordVaultRecoveryCandidateKind.recovery);
    expect(await target.readAsBytes(), source);
    expect(await recovery.exists(), isFalse);
    expect(provider.captureCalls, 1);
    expect(provider.metadataCaptureCalls, 0);
    expect(provider.capturedUnlinkCalls, 1);
  });
}
