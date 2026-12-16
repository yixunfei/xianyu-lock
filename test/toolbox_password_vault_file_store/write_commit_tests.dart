import 'dependencies.dart';
import 'support.dart';

void registerPasswordVaultFileStoreWriteCommitTests(
  PasswordVaultFileStoreTestContext context,
) {
  _registerCreatesAndUpdatesAVaultWithCompareAndSwap(context);
  _registerExclusivePendingCreationPreservesTheNormalCreateAndUpdateFlow(
    context,
  );
  _registerUnrelatedRecoveryBytesDoNotBlockCreation(context);
  _registerHistoricalRecoveryBytesDoNotBlockUpdates(context);
  _registerRejectsAPreexistingDeterministicPendingLeaf(context);
  _registerRejectsANonFilePendingLeafWithoutReplacingIt(context);
  _registerRejectsAPendingSymlinkWithoutFollowingIt(context);
  _registerRejectsAStaleWriterWithoutChangingTheCurrentFile(context);
  _registerDetectsASameLengthExternalWriteBeforeTargetRename(context);
  _registerRejectsASameLengthTargetRewriteAfterCandidateRename(context);
  _registerRejectsCallerCandidateMutationDuringCommit(context);
  _registerSerializesCompetingWritersSoOnlyOneStaleCASSucceeds(context);
  _registerPreservesRecoveryCandidatesUntilUserAuthentication(context);
}

void _registerCreatesAndUpdatesAVaultWithCompareAndSwap(
  PasswordVaultFileStoreTestContext context,
) {
  test('creates and updates a vault with compare-and-swap', () async {
    final file = context.file;
    final store = context.store;
    final first = passwordVaultFileStoreTestValidBytes(1);
    final created = await store.writeAtomically(
      file: file,
      bytes: first,
      expectedSha256: null,
      validator: passwordVaultFileStoreTestValidateVault,
    );
    expect(created.previousSha256Hex, isNull);
    expect(created.sha256Hex, sha256.convert(first).toString());
    expect(await file.readAsBytes(), first);

    final second = passwordVaultFileStoreTestValidBytes(2);
    final updated = await store.writeAtomically(
      file: file,
      bytes: second,
      expectedSha256: created.sha256Hex,
      validator: passwordVaultFileStoreTestValidateVault,
    );
    expect(updated.previousSha256Hex, created.sha256Hex);
    expect(updated.sha256Hex, sha256.convert(second).toString());
    expect(await file.readAsBytes(), second);
    expect(await File('${file.path}.recovery').exists(), isFalse);
  });
}

void _registerExclusivePendingCreationPreservesTheNormalCreateAndUpdateFlow(
  PasswordVaultFileStoreTestContext context,
) {
  test(
    'exclusive pending creation preserves the normal create and update flow',
    () async {
      final file = context.file;
      const token = '11111111111111111111111111111111';
      final deterministic = createPureDartPasswordVaultFileStore(
        maxBytes: 1024,
        sidecarTokenGeneratorForTesting: () => token,
      );
      final first = passwordVaultFileStoreTestValidBytes(21);
      final created = await deterministic.writeAtomically(
        file: file,
        bytes: first,
        expectedSha256: null,
        validator: passwordVaultFileStoreTestValidateVault,
      );
      final second = passwordVaultFileStoreTestValidBytes(22);
      final updated = await deterministic.writeAtomically(
        file: file,
        bytes: second,
        expectedSha256: created.sha256Hex,
        validator: passwordVaultFileStoreTestValidateVault,
      );

      expect(updated.previousLength, first.length);
      expect(await file.readAsBytes(), second);
      expect(await File('${file.path}.$token.pending').exists(), isFalse);
      expect(await File('${file.path}.$token.recovery').exists(), isFalse);
    },
  );
}

void _registerUnrelatedRecoveryBytesDoNotBlockCreation(
  PasswordVaultFileStoreTestContext context,
) {
  test('unrelated recovery bytes do not block vault creation', () async {
    final directory = context.directory;
    final file = context.file;
    final other = File(
      '${directory.path}${Platform.pathSeparator}'
      'other.vspvault.22222222222222222222222222222222.pending',
    );
    await other.writeAsBytes(<int>[1, 2, 3, 4, 5, 6], flush: true);
    const token = '33333333333333333333333333333333';
    final bounded = createPureDartPasswordVaultFileStore(
      maxBytes: 1024,
      maxRecoveryScanBytes: 9,
      sidecarTokenGeneratorForTesting: () => token,
    );

    final created = await bounded.writeAtomically(
      file: file,
      bytes: passwordVaultFileStoreTestValidBytes(23),
      expectedSha256: null,
      validator: passwordVaultFileStoreTestValidateVault,
    );

    expect(created.previousSha256Hex, isNull);
    expect(await file.exists(), isTrue);
    expect(await File('${file.path}.$token.pending').exists(), isFalse);
    expect(await other.readAsBytes(), <int>[1, 2, 3, 4, 5, 6]);
  });
}

void _registerHistoricalRecoveryBytesDoNotBlockUpdates(
  PasswordVaultFileStoreTestContext context,
) {
  test('historical recovery bytes do not block vault updates', () async {
    final directory = context.directory;
    final file = context.file;
    final committed = passwordVaultFileStoreTestValidBytes(24);
    await file.writeAsBytes(committed, flush: true);
    final other = File(
      '${directory.path}${Platform.pathSeparator}'
      'other.vspvault.44444444444444444444444444444444.failed',
    );
    await other.writeAsBytes(<int>[1, 2, 3], flush: true);
    const token = '55555555555555555555555555555555';
    final bounded = createPureDartPasswordVaultFileStore(
      maxBytes: 1024,
      maxRecoveryScanBytes: 10,
      sidecarTokenGeneratorForTesting: () => token,
    );

    final updated = await bounded.writeAtomically(
      file: file,
      bytes: passwordVaultFileStoreTestValidBytes(25),
      expectedSha256: sha256.convert(committed).toString(),
      validator: passwordVaultFileStoreTestValidateVault,
    );

    expect(updated.previousSha256Hex, sha256.convert(committed).toString());
    expect(await file.readAsBytes(), passwordVaultFileStoreTestValidBytes(25));
    expect(await File('${file.path}.$token.pending').exists(), isFalse);
    expect(await File('${file.path}.$token.recovery').exists(), isFalse);
    expect(await other.readAsBytes(), <int>[1, 2, 3]);
  });
}

void _registerRejectsAPreexistingDeterministicPendingLeaf(
  PasswordVaultFileStoreTestContext context,
) {
  test('rejects a preexisting deterministic pending leaf', () async {
    final file = context.file;
    const token = '66666666666666666666666666666666';
    final pending = File('${file.path}.$token.pending');
    await pending.writeAsBytes(<int>[7, 8, 9], flush: true);
    final deterministic = createPureDartPasswordVaultFileStore(
      maxBytes: 1024,
      sidecarTokenGeneratorForTesting: () => token,
    );

    await expectLater(
      deterministic.writeAtomically(
        file: file,
        bytes: passwordVaultFileStoreTestValidBytes(26),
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

    expect(await file.exists(), isFalse);
    expect(await pending.readAsBytes(), <int>[7, 8, 9]);
  });
}

void _registerRejectsANonFilePendingLeafWithoutReplacingIt(
  PasswordVaultFileStoreTestContext context,
) {
  test('rejects a non-file pending leaf without replacing it', () async {
    final file = context.file;
    const token = '77777777777777777777777777777777';
    final pendingDirectory = Directory('${file.path}.$token.pending');
    await pendingDirectory.create();
    final deterministic = createPureDartPasswordVaultFileStore(
      maxBytes: 1024,
      sidecarTokenGeneratorForTesting: () => token,
    );

    await expectLater(
      deterministic.writeAtomically(
        file: file,
        bytes: passwordVaultFileStoreTestValidBytes(27),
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

    expect(await file.exists(), isFalse);
    expect(await pendingDirectory.exists(), isTrue);
  });
}

void _registerRejectsAPendingSymlinkWithoutFollowingIt(
  PasswordVaultFileStoreTestContext context,
) {
  test('rejects a pending symlink without following it', () async {
    final directory = context.directory;
    final file = context.file;
    const token = '88888888888888888888888888888888';
    final outside = File(
      '${directory.path}${Platform.pathSeparator}outside-pending.bin',
    );
    await outside.writeAsBytes(<int>[10, 11, 12], flush: true);
    final pendingLink = Link('${file.path}.$token.pending');
    try {
      await pendingLink.create(outside.path);
    } on FileSystemException {
      return;
    }
    final deterministic = createPureDartPasswordVaultFileStore(
      maxBytes: 1024,
      sidecarTokenGeneratorForTesting: () => token,
    );

    await expectLater(
      deterministic.writeAtomically(
        file: file,
        bytes: passwordVaultFileStoreTestValidBytes(28),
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

    expect(await file.exists(), isFalse);
    expect(await pendingLink.exists(), isTrue);
    expect(await outside.readAsBytes(), <int>[10, 11, 12]);
  });
}

void _registerRejectsAStaleWriterWithoutChangingTheCurrentFile(
  PasswordVaultFileStoreTestContext context,
) {
  test('rejects a stale writer without changing the current file', () async {
    final file = context.file;
    final store = context.store;
    final first = passwordVaultFileStoreTestValidBytes(1);
    final created = await store.writeAtomically(
      file: file,
      bytes: first,
      expectedSha256: null,
      validator: passwordVaultFileStoreTestValidateVault,
    );
    final second = passwordVaultFileStoreTestValidBytes(2);
    final updated = await store.writeAtomically(
      file: file,
      bytes: second,
      expectedSha256: created.sha256Hex,
      validator: passwordVaultFileStoreTestValidateVault,
    );

    expect(
      () => store.writeAtomically(
        file: file,
        bytes: passwordVaultFileStoreTestValidBytes(3),
        expectedSha256: created.sha256Hex,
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
    expect(updated.sha256Hex, sha256.convert(second).toString());
  });
}

void _registerDetectsASameLengthExternalWriteBeforeTargetRename(
  PasswordVaultFileStoreTestContext context,
) {
  test('detects a same-length external write before target rename', () async {
    final file = context.file;
    final committed = passwordVaultFileStoreTestValidBytes(1);
    final external = passwordVaultFileStoreTestValidBytes(9);
    await file.writeAsBytes(committed, flush: true);
    final digest = sha256.convert(committed).toString();
    final racingStore = createPureDartPasswordVaultFileStore(
      maxBytes: 1024,
      beforeTargetRenameForTesting: (target) async {
        await target.writeAsBytes(external, flush: true);
      },
    );

    await expectLater(
      racingStore.writeAtomically(
        file: file,
        bytes: passwordVaultFileStoreTestValidBytes(2),
        expectedSha256: digest,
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
    expect(await file.readAsBytes(), external);
    expect(await File('${file.path}.recovery').exists(), isFalse);
  });
}

void _registerRejectsASameLengthTargetRewriteAfterCandidateRename(
  PasswordVaultFileStoreTestContext context,
) {
  test('rejects a same-length target rewrite after candidate rename', () async {
    final file = context.file;
    final committed = passwordVaultFileStoreTestValidBytes(11);
    final candidate = passwordVaultFileStoreTestValidBytes(12);
    final external = passwordVaultFileStoreTestValidBytes(13);
    await file.writeAsBytes(committed, flush: true);
    final digest = sha256.convert(committed).toString();
    final racingStore = createPureDartPasswordVaultFileStore(
      maxBytes: 1024,
      afterTargetRenameForTesting: (target) async {
        await target.writeAsBytes(external, flush: true);
      },
    );

    await expectLater(
      racingStore.writeAtomically(
        file: file,
        bytes: candidate,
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
    final candidates = await racingStore.inspectRecoveryCandidates(file: file);
    expect(
      candidates.any(
        (item) =>
            item.kind ==
                ToolboxPasswordVaultRecoveryCandidateKind.failedCommit &&
            item.version?.sha256Hex == sha256.convert(external).toString(),
      ),
      isTrue,
    );
  });
}

void _registerRejectsCallerCandidateMutationDuringCommit(
  PasswordVaultFileStoreTestContext context,
) {
  test('rejects caller candidate mutation during commit', () async {
    final file = context.file;
    final committed = passwordVaultFileStoreTestValidBytes(14);
    final candidate = passwordVaultFileStoreTestValidBytes(15);
    final persistedCandidate = Uint8List.fromList(candidate);
    await file.writeAsBytes(committed, flush: true);
    final digest = sha256.convert(committed).toString();
    final racingStore = createPureDartPasswordVaultFileStore(
      maxBytes: 1024,
      beforeTargetRenameForTesting: (_) {
        candidate[candidate.length - 1] ^= 0x01;
      },
    );

    await expectLater(
      racingStore.writeAtomically(
        file: file,
        bytes: candidate,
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
    final candidates = await racingStore.inspectRecoveryCandidates(file: file);
    expect(
      candidates.any(
        (item) =>
            item.kind ==
                ToolboxPasswordVaultRecoveryCandidateKind.failedCommit &&
            item.version?.sha256Hex ==
                sha256.convert(persistedCandidate).toString(),
      ),
      isTrue,
    );
  });
}

void _registerSerializesCompetingWritersSoOnlyOneStaleCASSucceeds(
  PasswordVaultFileStoreTestContext context,
) {
  test('serializes competing writers so only one stale CAS succeeds', () async {
    final file = context.file;
    final store = context.store;
    final first = passwordVaultFileStoreTestValidBytes(1);
    final created = await store.writeAtomically(
      file: file,
      bytes: first,
      expectedSha256: null,
      validator: passwordVaultFileStoreTestValidateVault,
    );

    final results = await Future.wait<Object>(<Future<Object>>[
      store
          .writeAtomically(
            file: file,
            bytes: passwordVaultFileStoreTestValidBytes(2),
            expectedSha256: created.sha256Hex,
            validator: passwordVaultFileStoreTestValidateVault,
          )
          .then<Object>((value) => value)
          .catchError((Object error) => error),
      store
          .writeAtomically(
            file: file,
            bytes: passwordVaultFileStoreTestValidBytes(3),
            expectedSha256: created.sha256Hex,
            validator: passwordVaultFileStoreTestValidateVault,
          )
          .then<Object>((value) => value)
          .catchError((Object error) => error),
    ]);

    expect(
      results.whereType<ToolboxPasswordVaultFileWriteResult>(),
      hasLength(1),
    );
    expect(
      results.whereType<ToolboxPasswordVaultFileStoreException>().single.code,
      ToolboxPasswordVaultFileStoreError.conflict,
    );
    expect(
      await file.readAsBytes(),
      anyOf(
        equals(passwordVaultFileStoreTestValidBytes(2)),
        equals(passwordVaultFileStoreTestValidBytes(3)),
      ),
    );
  });
}

void _registerPreservesRecoveryCandidatesUntilUserAuthentication(
  PasswordVaultFileStoreTestContext context,
) {
  test('preserves recovery candidates until user authentication', () async {
    final file = context.file;
    final store = context.store;
    final committed = passwordVaultFileStoreTestValidBytes(1);
    final recovery = File(
      '${file.path}.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.recovery',
    );
    await recovery.writeAsBytes(committed, flush: true);
    final pending = File(
      '${file.path}.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.pending',
    );
    await pending.writeAsBytes(
      passwordVaultFileStoreTestValidBytes(2),
      flush: true,
    );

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
    expect(await recovery.readAsBytes(), committed);
    expect(
      await pending.readAsBytes(),
      passwordVaultFileStoreTestValidBytes(2),
    );
  });
}
