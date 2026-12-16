import 'dependencies.dart';
import 'support.dart';

void registerSecureFileHandlePlatformCapabilityTests() {
  _registerCapabilityNegotiationUsesAnExactVersionedSchema();
  _registerCapabilityAndOperationResponsesRejectSchemaDrift();
  _registerMissingMobilePluginFailsClosedBeforeOpeningAPath();
  _registerUnsupportedPlatformPathNeverInvokesTheNativeChannel();
  _registerWriterSendsSequentialOffsetsAndEnforcesBothByteLimits();
  _registerPartialNativeProgressIsRetainedForExactSettlement();
}

void _registerCapabilityNegotiationUsesAnExactVersionedSchema() {
  test('capability negotiation uses an exact versioned schema', () async {
    const channel = secureFileHandleTestChannel;
    MethodCall? observed;
    secureFileHandleTestMockChannel(channel, (call) {
      observed = call;
      return secureFileHandleTestCapabilitiesResponse();
    });
    const provider = ToolboxPlatformSecureFileHandleProvider(
      supportedPlatformForTesting: true,
      channelForTesting: channel,
    );

    expect(await provider.support(), ToolboxSecureFileHandleSupport.supported);
    expect(observed?.method, 'getCapabilities');
    final arguments = observed?.arguments as Map<Object?, Object?>;
    expect(arguments.keys.toSet(), <String>{'protocolVersion', 'requestId'});
    expect(arguments['protocolVersion'], 1);
    expect(arguments['requestId'], matches(RegExp(r'^[A-Za-z0-9_-]{22}$')));
  });
}

void _registerCapabilityAndOperationResponsesRejectSchemaDrift() {
  test('capability and operation responses reject schema drift', () async {
    const channel = secureFileHandleTestChannel;
    secureFileHandleTestMockChannel(channel, (call) {
      if (call.method == 'getCapabilities') {
        return <String, Object>{
          ...secureFileHandleTestCapabilitiesResponse(),
          'unexpected': true,
        };
      }
      fail('No operation may follow a rejected capability response.');
    });
    const provider = ToolboxPlatformSecureFileHandleProvider(
      supportedPlatformForTesting: true,
      channelForTesting: channel,
    );

    await expectLater(
      provider.support(),
      throwsA(
        secureFileHandleTestError(ToolboxSecureFileHandleError.unavailable),
      ),
    );

    final platform = SecureFileHandleTestChannelPlatform(
      createResponse: <String, Object?>{
        'protocolVersion': 1,
        'status': 'opened',
        'handleId': secureFileHandleTestOpaqueHandleId,
        'unexpected': true,
      },
    );
    secureFileHandleTestMockChannel(channel, platform.handle);
    await expectLater(
      provider.createExclusive(
        absolutePath: secureFileHandleTestAbsolutePath('schema-drift'),
        maximumBytes: 4,
      ),
      throwsA(
        secureFileHandleTestError(ToolboxSecureFileHandleError.unavailable),
      ),
    );
  });
}

void _registerMissingMobilePluginFailsClosedBeforeOpeningAPath() {
  test('missing mobile plugin fails closed before opening a path', () async {
    const channel = secureFileHandleTestChannel;
    const provider = ToolboxPlatformSecureFileHandleProvider(
      supportedPlatformForTesting: true,
      channelForTesting: channel,
    );

    await expectLater(
      provider.support(),
      throwsA(
        secureFileHandleTestError(ToolboxSecureFileHandleError.unavailable),
      ),
    );
    await expectLater(
      provider.createExclusive(
        absolutePath: secureFileHandleTestAbsolutePath('missing-plugin'),
        maximumBytes: 4,
      ),
      throwsA(
        secureFileHandleTestError(ToolboxSecureFileHandleError.unavailable),
      ),
    );
  });
}

void _registerUnsupportedPlatformPathNeverInvokesTheNativeChannel() {
  test('unsupported platform path never invokes the native channel', () async {
    const channel = secureFileHandleTestChannel;
    var calls = 0;
    secureFileHandleTestMockChannel(channel, (call) {
      calls += 1;
      return secureFileHandleTestCapabilitiesResponse();
    });
    const provider = ToolboxPlatformSecureFileHandleProvider(
      supportedPlatformForTesting: false,
      channelForTesting: channel,
    );

    expect(
      await provider.support(),
      ToolboxSecureFileHandleSupport.unsupportedPlatform,
    );
    expect(calls, 0);
  });
}

void _registerWriterSendsSequentialOffsetsAndEnforcesBothByteLimits() {
  test(
    'writer sends sequential offsets and enforces both byte limits',
    () async {
      const channel = secureFileHandleTestChannel;
      final platform = SecureFileHandleTestChannelPlatform();
      secureFileHandleTestMockChannel(channel, platform.handle);
      const provider = ToolboxPlatformSecureFileHandleProvider(
        supportedPlatformForTesting: true,
        channelForTesting: channel,
      );
      final writer = await provider.createExclusive(
        absolutePath: secureFileHandleTestAbsolutePath('sequential'),
        maximumBytes: 4,
      );

      await writer.write(Uint8List.fromList(<int>[1, 2, 3]));
      await writer.write(Uint8List.fromList(<int>[4]));
      expect(platform.writeOffsets, <int>[0, 3]);
      expect(writer.offset, 4);
      await expectLater(
        writer.write(Uint8List.fromList(<int>[5])),
        throwsA(
          secureFileHandleTestError(ToolboxSecureFileHandleError.invalidInput),
        ),
      );
      expect(platform.writeOffsets, <int>[0, 3]);
      await writer.finalize(expectedLength: 4);

      final bounded = await provider.createExclusive(
        absolutePath: secureFileHandleTestAbsolutePath('chunk-limit'),
        maximumBytes: ToolboxPlatformSecureFileHandleProvider.maximumFileBytes,
      );
      final writeCallsBefore = platform.writeOffsets.length;
      await expectLater(
        bounded.write(
          Uint8List(
            ToolboxPlatformSecureFileHandleProvider.maximumChunkBytes + 1,
          ),
        ),
        throwsA(
          secureFileHandleTestError(ToolboxSecureFileHandleError.invalidInput),
        ),
      );
      expect(platform.writeOffsets, hasLength(writeCallsBefore));
      await bounded.abort();

      final callsBeforeOversize = platform.calls;
      await expectLater(
        provider.createExclusive(
          absolutePath: secureFileHandleTestAbsolutePath('file-limit'),
          maximumBytes:
              ToolboxPlatformSecureFileHandleProvider.maximumFileBytes + 1,
        ),
        throwsA(
          secureFileHandleTestError(ToolboxSecureFileHandleError.invalidInput),
        ),
      );
      expect(platform.calls, callsBeforeOversize);
    },
  );
}

void _registerPartialNativeProgressIsRetainedForExactSettlement() {
  test('partial native progress is retained for exact settlement', () async {
    const channel = secureFileHandleTestChannel;
    final platform = SecureFileHandleTestChannelPlatform(partialWriteBytes: 2);
    secureFileHandleTestMockChannel(channel, platform.handle);
    const provider = ToolboxPlatformSecureFileHandleProvider(
      supportedPlatformForTesting: true,
      channelForTesting: channel,
    );
    final writer = await provider.createExclusive(
      absolutePath: secureFileHandleTestAbsolutePath('partial-progress'),
      maximumBytes: 4,
    );

    await expectLater(
      writer.write(Uint8List.fromList(<int>[1, 2, 3, 4])),
      throwsA(
        secureFileHandleTestError(ToolboxSecureFileHandleError.writeFailed),
      ),
    );
    expect(writer.offset, 2);
    await writer.finalize(expectedLength: 2);
    expect(writer.isClosed, isTrue);
    await provider.releaseFinalized(writer);
  });
}
