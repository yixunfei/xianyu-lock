import 'dependencies.dart';
import 'support.dart';

void registerSecureFileHandlePlatformCaptureWriterTests() {
  _registerFinalizedRenameIsNoReplaceIdentityBoundAndOneShot();
  _registerRenameConflictRetainsItsSealAndIndeterminateConsumesIt();
  _registerExistingCaptureBindsExactVersionAndMovesNoReplaceOnce();
  _registerExistingCaptureVersionMismatchFailsAsConflict();
  _registerMetadataCapturePermitsEmptyFilesAndUnlinksOneShot();
  _registerIndeterminateUnlinkConsumesCaptureAndIsNeverRetried();
  _registerFinalizedAndAbortedWritersAreNonReusable();
  _registerWriterMapsADisappearingMobilePluginToUnavailable();
}

void _registerFinalizedRenameIsNoReplaceIdentityBoundAndOneShot() {
  test(
    'finalized rename is no-replace, identity-bound, and one-shot',
    () async {
      const channel = secureFileHandleTestChannel;
      final platform = SecureFileHandleTestChannelPlatform();
      secureFileHandleTestMockChannel(channel, platform.handle);
      const provider = ToolboxPlatformSecureFileHandleProvider(
        supportedPlatformForTesting: true,
        channelForTesting: channel,
      );
      final writer = await provider.createExclusive(
        absolutePath: secureFileHandleTestAbsolutePath('rename-source'),
        maximumBytes: 1,
      );
      await writer.write(Uint8List.fromList(<int>[1]));
      await writer.finalize(expectedLength: 1);
      final target = secureFileHandleTestAbsolutePath('rename-target');

      expect(
        await provider.renameFinalizedNoReplace(
          writer: writer,
          targetAbsolutePath: target,
        ),
        ToolboxSecureFileRenameOutcome.renamedDurable,
      );
      expect(platform.renameTargets, <String>[target]);
      await expectLater(
        provider.renameFinalizedNoReplace(
          writer: writer,
          targetAbsolutePath: target,
        ),
        throwsA(secureFileHandleTestError(ToolboxSecureFileHandleError.closed)),
      );
    },
  );
}

void _registerRenameConflictRetainsItsSealAndIndeterminateConsumesIt() {
  test(
    'rename conflict retains its seal and indeterminate consumes it',
    () async {
      const channel = secureFileHandleTestChannel;
      final platform = SecureFileHandleTestChannelPlatform(
        renameStatus: 'conflict',
        renameConsumed: false,
      );
      secureFileHandleTestMockChannel(channel, platform.handle);
      const provider = ToolboxPlatformSecureFileHandleProvider(
        supportedPlatformForTesting: true,
        channelForTesting: channel,
      );
      final conflicted = await provider.createExclusive(
        absolutePath: secureFileHandleTestAbsolutePath(
          'rename-conflict-source',
        ),
        maximumBytes: 1,
      );
      await conflicted.write(Uint8List.fromList(<int>[1]));
      await conflicted.finalize(expectedLength: 1);

      await expectLater(
        provider.renameFinalizedNoReplace(
          writer: conflicted,
          targetAbsolutePath: secureFileHandleTestAbsolutePath(
            'rename-conflict-target',
          ),
        ),
        throwsA(
          secureFileHandleTestError(ToolboxSecureFileHandleError.conflict),
        ),
      );
      await provider.releaseFinalized(conflicted);
      expect(platform.releaseCalls, 1);

      platform.renameStatus = 'renamedIndeterminate';
      platform.renameConsumed = true;
      final indeterminate = await provider.createExclusive(
        absolutePath: secureFileHandleTestAbsolutePath(
          'rename-indeterminate-source',
        ),
        maximumBytes: 1,
      );
      await indeterminate.write(Uint8List.fromList(<int>[2]));
      await indeterminate.finalize(expectedLength: 1);
      expect(
        await provider.renameFinalizedNoReplace(
          writer: indeterminate,
          targetAbsolutePath: secureFileHandleTestAbsolutePath(
            'rename-indeterminate-target',
          ),
        ),
        ToolboxSecureFileRenameOutcome.renamedIndeterminate,
      );
      await provider.releaseFinalized(indeterminate);
      expect(platform.releaseCalls, 1);
    },
  );
}

void _registerExistingCaptureBindsExactVersionAndMovesNoReplaceOnce() {
  test(
    'existing capture binds exact version and moves no-replace once',
    () async {
      const channel = secureFileHandleTestChannel;
      final platform = SecureFileHandleTestChannelPlatform();
      secureFileHandleTestMockChannel(channel, platform.handle);
      const provider = ToolboxPlatformSecureFileHandleProvider(
        supportedPlatformForTesting: true,
        channelForTesting: channel,
      );
      final source = secureFileHandleTestAbsolutePath('captured-source');
      const digest =
          '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
      final capture = await provider.captureExisting(
        absolutePath: source,
        expectedLength: 7,
        expectedSha256Hex: digest,
      );
      expect(capture.absolutePath, source);
      expect(capture.length, 7);
      expect(capture.sha256Hex, digest);
      expect(platform.capturePaths, <String>[source]);
      expect(platform.captureLengths, <int>[7]);
      expect(platform.captureDigests, <String>[digest]);
      final target = secureFileHandleTestAbsolutePath('captured-target');
      expect(
        await provider.renameCapturedNoReplace(
          capture: capture,
          targetAbsolutePath: target,
        ),
        ToolboxSecureFileRenameOutcome.renamedDurable,
      );
      expect(platform.capturedRenameTargets, <String>[target]);
      expect(capture.isClosed, isTrue);
      await expectLater(
        provider.renameCapturedNoReplace(
          capture: capture,
          targetAbsolutePath: target,
        ),
        throwsA(secureFileHandleTestError(ToolboxSecureFileHandleError.closed)),
      );
      await provider.releaseCaptured(capture);
      expect(platform.releaseCapturedCalls, 0);
    },
  );
}

void _registerExistingCaptureVersionMismatchFailsAsConflict() {
  test('existing capture version mismatch fails as conflict', () async {
    const channel = secureFileHandleTestChannel;
    final platform = SecureFileHandleTestChannelPlatform(
      captureStatus: 'conflict',
    );
    secureFileHandleTestMockChannel(channel, platform.handle);
    const provider = ToolboxPlatformSecureFileHandleProvider(
      supportedPlatformForTesting: true,
      channelForTesting: channel,
    );

    await expectLater(
      provider.captureExisting(
        absolutePath: secureFileHandleTestAbsolutePath('capture-conflict'),
        expectedLength: 1,
        expectedSha256Hex:
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      ),
      throwsA(secureFileHandleTestError(ToolboxSecureFileHandleError.conflict)),
    );
    expect(platform.capturedRenameTargets, isEmpty);
  });
}

void _registerMetadataCapturePermitsEmptyFilesAndUnlinksOneShot() {
  test('metadata capture permits empty files and unlinks one-shot', () async {
    const channel = secureFileHandleTestChannel;
    final platform = SecureFileHandleTestChannelPlatform();
    secureFileHandleTestMockChannel(channel, platform.handle);
    const provider = ToolboxPlatformSecureFileHandleProvider(
      supportedPlatformForTesting: true,
      channelForTesting: channel,
    );
    final source = secureFileHandleTestAbsolutePath('metadata-capture');

    final capture = await provider.captureExistingMetadata(
      absolutePath: source,
      expectedLength: 0,
    );
    expect(capture.absolutePath, source);
    expect(capture.length, 0);
    expect(capture.sha256Hex, isNull);
    expect(platform.metadataCapturePaths, <String>[source]);
    expect(platform.metadataCaptureLengths, <int>[0]);
    expect(
      await provider.unlinkCaptured(capture: capture),
      ToolboxSecureFileUnlinkOutcome.unlinkedDurable,
    );
    expect(platform.unlinkCapturedCalls, 1);
    expect(capture.isClosed, isTrue);
    await expectLater(
      provider.unlinkCaptured(capture: capture),
      throwsA(secureFileHandleTestError(ToolboxSecureFileHandleError.closed)),
    );
    await provider.releaseCaptured(capture);
    expect(platform.releaseCapturedCalls, 0);
  });
}

void _registerIndeterminateUnlinkConsumesCaptureAndIsNeverRetried() {
  test('indeterminate unlink consumes capture and is never retried', () async {
    const channel = secureFileHandleTestChannel;
    final platform = SecureFileHandleTestChannelPlatform(
      unlinkStatus: 'unlinkedIndeterminate',
    );
    secureFileHandleTestMockChannel(channel, platform.handle);
    const provider = ToolboxPlatformSecureFileHandleProvider(
      supportedPlatformForTesting: true,
      channelForTesting: channel,
    );
    final capture = await provider.captureExistingMetadata(
      absolutePath: secureFileHandleTestAbsolutePath('metadata-indeterminate'),
      expectedLength: 1,
    );

    expect(
      await provider.unlinkCaptured(capture: capture),
      ToolboxSecureFileUnlinkOutcome.unlinkedIndeterminate,
    );
    expect(capture.isClosed, isTrue);
    await provider.releaseCaptured(capture);
    expect(platform.unlinkCapturedCalls, 1);
    expect(platform.releaseCapturedCalls, 0);
  });
}

void _registerFinalizedAndAbortedWritersAreNonReusable() {
  test('finalized and aborted writers are non-reusable', () async {
    const channel = secureFileHandleTestChannel;
    final platform = SecureFileHandleTestChannelPlatform();
    secureFileHandleTestMockChannel(channel, platform.handle);
    const provider = ToolboxPlatformSecureFileHandleProvider(
      supportedPlatformForTesting: true,
      channelForTesting: channel,
    );
    final finalized = await provider.createExclusive(
      absolutePath: secureFileHandleTestAbsolutePath('finalized'),
      maximumBytes: 1,
    );
    await finalized.write(Uint8List.fromList(<int>[1]));
    await finalized.finalize(expectedLength: 1);
    expect(finalized.isClosed, isTrue);
    await expectLater(
      finalized.write(Uint8List.fromList(<int>[2])),
      throwsA(secureFileHandleTestError(ToolboxSecureFileHandleError.closed)),
    );
    await expectLater(
      finalized.finalize(expectedLength: 1),
      throwsA(secureFileHandleTestError(ToolboxSecureFileHandleError.closed)),
    );
    await provider.releaseFinalized(finalized);

    final aborted = await provider.createExclusive(
      absolutePath: secureFileHandleTestAbsolutePath('aborted'),
      maximumBytes: 1,
    );
    await aborted.abort();
    await aborted.abort();
    expect(aborted.isClosed, isTrue);
    await expectLater(
      aborted.write(Uint8List.fromList(<int>[1])),
      throwsA(secureFileHandleTestError(ToolboxSecureFileHandleError.closed)),
    );
    expect(platform.abortCalls, 1);
  });
}

void _registerWriterMapsADisappearingMobilePluginToUnavailable() {
  test('writer maps a disappearing mobile plugin to unavailable', () async {
    const channel = secureFileHandleTestChannel;
    final platform = SecureFileHandleTestChannelPlatform();
    secureFileHandleTestMockChannel(channel, platform.handle);
    const provider = ToolboxPlatformSecureFileHandleProvider(
      supportedPlatformForTesting: true,
      channelForTesting: channel,
    );
    final writer = await provider.createExclusive(
      absolutePath: secureFileHandleTestAbsolutePath('disappearing-plugin'),
      maximumBytes: 1,
    );
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null);

    await expectLater(
      writer.write(Uint8List.fromList(<int>[1])),
      throwsA(
        secureFileHandleTestError(ToolboxSecureFileHandleError.unavailable),
      ),
    );
  });
}
