import 'dependencies.dart';
import 'support.dart';

typedef _DeleteSidecarFixture = ({
  File recovery,
  File pending,
  File failed,
  File ambiguous,
  File uppercase,
  File tokenless,
  Directory canonicalDirectory,
  Link canonicalLink,
  bool linkCreated,
  File outside,
});

typedef _PurgeSidecarFixture = ({
  File recovery,
  File pending,
  File failed,
  File ambiguous,
  File uppercase,
  File tokenless,
  Directory canonicalDirectory,
  Link canonicalLink,
  bool linkCreated,
  File outside,
  File otherSidecar,
});

void registerPasswordVaultFileStoreRecoveryPurgeTests(
  PasswordVaultFileStoreTestContext context,
) {
  _registerDeletesTheExactTargetAndOnlyItsCanonicalRecoveryCopies(context);
  _registerPurgesAllCanonicalSuffixesForOnlyTheAuthenticatedExactTarget(
    context,
  );
  _registerNewCanonicalResidualFailsBeforeTargetDeletion(context);
  _registerDeleteScopeFingerprintRejectsSameCountSameLengthLeafSwitch(context);
  _registerSidecarPurgeRemainsAvailableAfterTheWriteByteBudgetIsFull(context);
  _registerExactCandidatePurgeRestoresWriteCapacity(context);
}

void _registerDeletesTheExactTargetAndOnlyItsCanonicalRecoveryCopies(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'deletes the exact target and only its canonical recovery copies',
    () async {
      final directory = context.directory;
      final file = context.file;
      final store = context.store;
      final committed = passwordVaultFileStoreTestValidBytes(6);
      await file.writeAsBytes(committed, flush: true);
      final digest = sha256.convert(committed).toString();
      final sidecars = await _createDeleteSidecarFixture(file, directory);

      final scope = await store.inspectDeleteScope(file: file);
      expect(scope.targetVersion.sha256Hex, digest);
      expect(scope.canonicalSidecarCount, 3);
      expect(scope.canonicalSidecarBytes, 12);
      expect(scope.totalCiphertextBytes, 16);
      expect(scope.canonicalInventorySha256, hasLength(64));
      final staleScope = ToolboxPasswordVaultDeleteScope(
        targetVersion: ToolboxPasswordVaultFileVersion(
          length: committed.length,
          sha256Hex: ''.padLeft(64, '0'),
        ),
        canonicalSidecarCount: scope.canonicalSidecarCount,
        canonicalSidecarBytes: scope.canonicalSidecarBytes,
        canonicalInventorySha256: scope.canonicalInventorySha256,
      );

      await expectLater(
        store.deleteWithCas(
          file: file,
          expectedScope: staleScope,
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
      expect(await file.exists(), isTrue);

      final deleted = await store.deleteWithCas(
        file: file,
        expectedScope: scope,
        validator: passwordVaultFileStoreTestValidateVault,
      );
      await _expectDeleteSidecarResult(
        file: file,
        directory: directory,
        sidecars: sidecars,
        deleted: deleted,
        expectedDigest: digest,
      );
    },
  );
}

Future<_DeleteSidecarFixture> _createDeleteSidecarFixture(
  File file,
  Directory directory,
) async {
  final recovery = File(
    '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery',
  );
  final pending = File('${file.path}.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.pending');
  final failed = File('${file.path}.eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee.failed');
  final ambiguous = File('${file.path}.untrusted.recovery');
  final uppercase = File(
    '${file.path}.DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD.recovery',
  );
  final tokenless = File('${file.path}.pending');
  for (final candidate in <File>[
    recovery,
    pending,
    failed,
    ambiguous,
    uppercase,
    tokenless,
  ]) {
    await candidate.writeAsBytes(
      passwordVaultFileStoreTestValidBytes(5),
      flush: true,
    );
  }
  final canonicalDirectory = Directory(
    '${file.path}.cccccccccccccccccccccccccccccccc.pending',
  );
  await canonicalDirectory.create();
  final outside = File(
    '${directory.path}${Platform.pathSeparator}outside-delete.bin',
  );
  await outside.writeAsBytes(
    passwordVaultFileStoreTestValidBytes(11),
    flush: true,
  );
  final canonicalLink = Link(
    '${file.path}.dddddddddddddddddddddddddddddddd.failed',
  );
  var linkCreated = false;
  try {
    await canonicalLink.create(outside.path);
    linkCreated = true;
  } on FileSystemException {
    // Symlink creation may require an OS capability unavailable to CI.
  }
  return (
    recovery: recovery,
    pending: pending,
    failed: failed,
    ambiguous: ambiguous,
    uppercase: uppercase,
    tokenless: tokenless,
    canonicalDirectory: canonicalDirectory,
    canonicalLink: canonicalLink,
    linkCreated: linkCreated,
    outside: outside,
  );
}

Future<void> _expectDeleteSidecarResult({
  required File file,
  required Directory directory,
  required _DeleteSidecarFixture sidecars,
  required ToolboxPasswordVaultDeleteResult deleted,
  required String expectedDigest,
}) async {
  expect(await file.exists(), isFalse);
  expect(deleted.deletedTargetVersion.sha256Hex, expectedDigest);
  expect(deleted.deletedCanonicalSidecarCount, 3);
  expect(deleted.deletedCanonicalSidecarBytes, 12);
  for (final candidate in <File>[
    sidecars.recovery,
    sidecars.pending,
    sidecars.failed,
  ]) {
    expect(await candidate.exists(), isFalse);
  }
  for (final candidate in <File>[
    sidecars.ambiguous,
    sidecars.uppercase,
    sidecars.tokenless,
  ]) {
    expect(await candidate.exists(), isTrue);
  }
  expect(await sidecars.canonicalDirectory.exists(), isTrue);
  if (sidecars.linkCreated) {
    expect(await sidecars.canonicalLink.exists(), isTrue);
  }
  expect(
    await sidecars.outside.readAsBytes(),
    passwordVaultFileStoreTestValidBytes(11),
  );
  await _expectPasswordVaultLockFiles(file, directory);
}

void _registerPurgesAllCanonicalSuffixesForOnlyTheAuthenticatedExactTarget(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'purges all canonical suffixes for only the authenticated exact target',
    () async {
      final directory = context.directory;
      final file = context.file;
      final store = context.store;
      final committed = passwordVaultFileStoreTestValidBytes(12);
      await file.writeAsBytes(committed, flush: true);
      final targetVersion = ToolboxPasswordVaultFileVersion.fromBytes(
        committed,
      );
      final sidecars = await _createPurgeSidecarFixture(file, directory);

      var targetValidations = 0;
      final purgeScope = await store.inspectDeleteScope(file: file);
      final result = await store.purgeRecoverySidecarsWithCas(
        file: file,
        expectedScope: purgeScope,
        validator: (bytes) {
          targetValidations += 1;
          expect(bytes, committed);
          passwordVaultFileStoreTestValidateVault(bytes);
        },
        userAuthorized: true,
      );

      expect(targetValidations, 1);
      await _expectPurgeSidecarResult(
        store: store,
        file: file,
        directory: directory,
        committed: committed,
        targetVersion: targetVersion,
        sidecars: sidecars,
        result: result,
      );
    },
  );
}

Future<_PurgeSidecarFixture> _createPurgeSidecarFixture(
  File file,
  Directory directory,
) async {
  final recovery = File(
    '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery',
  );
  final pending = File('${file.path}.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.pending');
  final failed = File('${file.path}.cccccccccccccccccccccccccccccccc.failed');
  await recovery.writeAsBytes(<int>[0xde], flush: true);
  await pending.writeAsBytes(<int>[0xad, 0xbe], flush: true);
  await failed.writeAsBytes(<int>[0xef, 0x01, 0x02], flush: true);
  final ambiguous = File('${file.path}.untrusted.recovery');
  final uppercase = File(
    '${file.path}.DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD.pending',
  );
  final tokenless = File('${file.path}.failed');
  for (final candidate in <File>[ambiguous, uppercase, tokenless]) {
    await candidate.writeAsBytes(
      passwordVaultFileStoreTestValidBytes(13),
      flush: true,
    );
  }
  final canonicalDirectory = Directory(
    '${file.path}.eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee.recovery',
  );
  await canonicalDirectory.create();
  final outside = File(
    '${directory.path}${Platform.pathSeparator}outside-purge.bin',
  );
  await outside.writeAsBytes(
    passwordVaultFileStoreTestValidBytes(14),
    flush: true,
  );
  final canonicalLink = Link(
    '${file.path}.ffffffffffffffffffffffffffffffff.pending',
  );
  var linkCreated = false;
  try {
    await canonicalLink.create(outside.path);
    linkCreated = true;
  } on FileSystemException {
    // Symlink creation may require an OS capability unavailable to CI.
  }
  final otherTarget = File(
    '${directory.path}${Platform.pathSeparator}other.vspvault',
  );
  await otherTarget.writeAsBytes(
    passwordVaultFileStoreTestValidBytes(15),
    flush: true,
  );
  final otherSidecar = File(
    '${otherTarget.path}.11111111111111111111111111111111.pending',
  );
  await otherSidecar.writeAsBytes(
    passwordVaultFileStoreTestValidBytes(16),
    flush: true,
  );
  return (
    recovery: recovery,
    pending: pending,
    failed: failed,
    ambiguous: ambiguous,
    uppercase: uppercase,
    tokenless: tokenless,
    canonicalDirectory: canonicalDirectory,
    canonicalLink: canonicalLink,
    linkCreated: linkCreated,
    outside: outside,
    otherSidecar: otherSidecar,
  );
}

Future<void> _expectPurgeSidecarResult({
  required ToolboxPasswordVaultFileStore store,
  required File file,
  required Directory directory,
  required Uint8List committed,
  required ToolboxPasswordVaultFileVersion targetVersion,
  required _PurgeSidecarFixture sidecars,
  required ToolboxPasswordVaultRecoverySidecarsPurgeResult result,
}) async {
  expect(result.targetVersion.matches(targetVersion), isTrue);
  expect(result.deletedCanonicalSidecarCount, 3);
  expect(result.deletedCanonicalSidecarBytes, 6);
  expect(result.residualCanonicalSidecarCount, 0);
  expect(result.residualCanonicalSidecarBytes, 0);
  expect(result.complete, isTrue);
  expect(await file.readAsBytes(), committed);
  for (final candidate in <File>[
    sidecars.recovery,
    sidecars.pending,
    sidecars.failed,
  ]) {
    expect(await candidate.exists(), isFalse);
  }
  for (final candidate in <File>[
    sidecars.ambiguous,
    sidecars.uppercase,
    sidecars.tokenless,
    sidecars.otherSidecar,
  ]) {
    expect(await candidate.exists(), isTrue);
  }
  expect(await sidecars.canonicalDirectory.exists(), isTrue);
  if (sidecars.linkCreated) {
    expect(await sidecars.canonicalLink.exists(), isTrue);
  }
  expect(
    await sidecars.outside.readAsBytes(),
    passwordVaultFileStoreTestValidBytes(14),
  );
  expect(await store.inspectRecoveryCandidates(file: file), isEmpty);
  await _expectPasswordVaultLockFiles(file, directory);
}

Future<void> _expectPasswordVaultLockFiles(
  File file,
  Directory directory,
) async {
  expect(await File('${file.path}.lock').exists(), isTrue);
  expect(
    await File(
      '${directory.path}${Platform.pathSeparator}'
      '.cvt_password_vault_sidecars.lock',
    ).exists(),
    isTrue,
  );
}

void _registerNewCanonicalResidualFailsBeforeTargetDeletion(
  PasswordVaultFileStoreTestContext context,
) {
  test('new canonical residual fails before target deletion', () async {
    final file = context.file;
    final committed = passwordVaultFileStoreTestValidBytes(17);
    await file.writeAsBytes(committed, flush: true);
    final first = File('${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pending');
    final late = File('${file.path}.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.failed');
    await first.writeAsBytes(
      passwordVaultFileStoreTestValidBytes(18),
      flush: true,
    );
    final racingStore = createPureDartPasswordVaultFileStore(
      maxBytes: 1024,
      afterSidecarDeleteForTesting: (_, index) async {
        if (index == 0) {
          await late.writeAsBytes(
            passwordVaultFileStoreTestValidBytes(19),
            flush: true,
          );
        }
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
          ToolboxPasswordVaultFileStoreError.writeFailed,
        ),
      ),
    );
    expect(await file.readAsBytes(), committed);
    expect(await first.exists(), isFalse);
    expect(await late.readAsBytes(), passwordVaultFileStoreTestValidBytes(19));
  });
}

void _registerDeleteScopeFingerprintRejectsSameCountSameLengthLeafSwitch(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'delete scope fingerprint rejects same-count same-length leaf switch',
    () async {
      final directory = context.directory;
      final file = context.file;
      final store = context.store;
      final committed = passwordVaultFileStoreTestValidBytes(20);
      await file.writeAsBytes(committed, flush: true);
      final confirmedSidecar = File(
        '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pending',
      );
      await confirmedSidecar.writeAsBytes(
        passwordVaultFileStoreTestValidBytes(21),
        flush: true,
      );
      final confirmedScope = await store.inspectDeleteScope(file: file);
      final mirrorDirectory = Directory(
        '${directory.path}${Platform.pathSeparator}mirror',
      );
      await mirrorDirectory.create();
      final mirrorTarget = File(
        '${mirrorDirectory.path}${Platform.pathSeparator}vault.vspvault',
      );
      await mirrorTarget.writeAsBytes(committed, flush: true);
      await File(
        '${mirrorTarget.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pending',
      ).writeAsBytes(passwordVaultFileStoreTestValidBytes(21), flush: true);
      final mirrorScope = await store.inspectDeleteScope(file: mirrorTarget);
      expect(
        mirrorScope.canonicalInventorySha256,
        confirmedScope.canonicalInventorySha256,
      );
      final emptyFirst = File(
        '${mirrorDirectory.path}${Platform.pathSeparator}empty-a.vspvault',
      );
      final emptySecond = File(
        '${mirrorDirectory.path}${Platform.pathSeparator}empty-b.vspvault',
      );
      await emptyFirst.writeAsBytes(committed, flush: true);
      await emptySecond.writeAsBytes(committed, flush: true);
      final emptyFirstScope = await store.inspectDeleteScope(file: emptyFirst);
      final emptySecondScope = await store.inspectDeleteScope(
        file: emptySecond,
      );
      expect(emptyFirstScope.canonicalSidecarCount, 0);
      expect(emptySecondScope.canonicalSidecarCount, 0);
      expect(
        emptyFirstScope.canonicalInventorySha256,
        isNot(emptySecondScope.canonicalInventorySha256),
      );
      final switchedSidecar = File(
        '${file.path}.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.pending',
      );
      await confirmedSidecar.rename(switchedSidecar.path);
      final switchedScope = await store.inspectDeleteScope(file: file);
      expect(
        switchedScope.canonicalSidecarCount,
        confirmedScope.canonicalSidecarCount,
      );
      expect(
        switchedScope.canonicalSidecarBytes,
        confirmedScope.canonicalSidecarBytes,
      );
      expect(
        switchedScope.canonicalInventorySha256,
        isNot(confirmedScope.canonicalInventorySha256),
      );

      await expectLater(
        store.deleteWithCas(
          file: file,
          expectedScope: confirmedScope,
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
      expect(await file.readAsBytes(), committed);
      expect(
        await switchedSidecar.readAsBytes(),
        passwordVaultFileStoreTestValidBytes(21),
      );
    },
  );
}

void _registerSidecarPurgeRemainsAvailableAfterTheWriteByteBudgetIsFull(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'sidecar purge remains available after the write byte budget is full',
    () async {
      final file = context.file;
      final bounded = createPureDartPasswordVaultFileStore(
        maxBytes: 1024,
        maxRecoveryScanBytes: 8,
      );
      final committed = passwordVaultFileStoreTestValidBytes(21);
      await file.writeAsBytes(committed, flush: true);
      final first = File(
        '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pending',
      );
      final second = File(
        '${file.path}.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.recovery',
      );
      await first.writeAsBytes(
        passwordVaultFileStoreTestLargeValidBytes(64, 22),
        flush: true,
      );
      await second.writeAsBytes(
        passwordVaultFileStoreTestLargeValidBytes(64, 23),
        flush: true,
      );

      final scope = await bounded.inspectDeleteScope(file: file);
      expect(scope.canonicalSidecarCount, 2);
      expect(scope.canonicalSidecarBytes, 128);
      final result = await bounded.deleteWithCas(
        file: file,
        expectedScope: scope,
        validator: passwordVaultFileStoreTestValidateVault,
      );

      expect(result.deletedCanonicalSidecarCount, 2);
      expect(await file.exists(), isFalse);
      expect(await first.exists(), isFalse);
      expect(await second.exists(), isFalse);
    },
  );
}

void _registerExactCandidatePurgeRestoresWriteCapacity(
  PasswordVaultFileStoreTestContext context,
) {
  test('stale candidates do not block writes and remain purgeable', () async {
    final file = context.file;
    final bounded = createPureDartPasswordVaultFileStore(
      maxBytes: 1024,
      maxRecoveryScanBytes: 12,
    );
    final committed = passwordVaultFileStoreTestValidBytes(24);
    final firstBytes = passwordVaultFileStoreTestValidBytes(25);
    final secondBytes = passwordVaultFileStoreTestValidBytes(26);
    await file.writeAsBytes(committed, flush: true);
    final first = File('${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pending');
    final second = File(
      '${file.path}.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.recovery',
    );
    await first.writeAsBytes(firstBytes, flush: true);
    await second.writeAsBytes(secondBytes, flush: true);
    final targetVersion = ToolboxPasswordVaultFileVersion.fromBytes(committed);

    final updated = await bounded.writeAtomically(
      file: file,
      bytes: passwordVaultFileStoreTestValidBytes(27),
      expectedSha256: targetVersion.sha256Hex,
      validator: passwordVaultFileStoreTestValidateVault,
    );
    final updatedTarget = ToolboxPasswordVaultFileVersion(
      length: updated.length,
      sha256Hex: updated.sha256Hex,
    );

    final purged = await bounded.purgeRecoveryCandidate(
      target: file,
      candidate: first,
      expectedCandidate: ToolboxPasswordVaultFileVersion.fromBytes(firstBytes),
      expectedTarget: updatedTarget,
      authenticator: passwordVaultFileStoreTestValidateVault,
      userAuthorized: true,
    );
    expect(purged.kind, ToolboxPasswordVaultRecoveryCandidateKind.pending);
    expect(purged.deletedVersion.length, firstBytes.length);
    expect(await first.exists(), isFalse);
    expect(await second.exists(), isTrue);

    expect(updated.previousSha256Hex, targetVersion.sha256Hex);
    expect(await file.readAsBytes(), passwordVaultFileStoreTestValidBytes(27));
  });
}
