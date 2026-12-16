import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/carrier_registry/current_carrier_operation_registry.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  _testPlatformCapabilityModels();
  _testPlatformCapabilityRegistry();
  _testCurrentPlatformReporting();
  _testCarrierCapabilityResolver();
}

void _testPlatformCapabilityModels() {
  group('platform capability models', () {
    test('requires explicit operations and write output profiles', () {
      expect(
        () => SteganographyPlatformCodecCapability(
          platform: SteganographyRuntimePlatform.windows,
          codecId: _codecId,
          backendId: _backendId,
          mediaKinds: const <ToolboxSteganographyMediaKind>{
            ToolboxSteganographyMediaKind.image,
          },
          operations: _operations(),
        ),
        throwsArgumentError,
      );

      final unavailable = SteganographyPlatformCodecCapability.unavailable(
        platform: SteganographyRuntimePlatform.windows,
        codecId: _codecId,
        backendId: _backendId,
        mediaKinds: const <ToolboxSteganographyMediaKind>{
          ToolboxSteganographyMediaKind.image,
        },
        detailCode: 'backend-not-ready',
      );
      expect(
        SteganographyCarrierOperation.values.every(
          (operation) => !unavailable.supports(operation),
        ),
        isTrue,
      );
    });

    test('rejects duplicate or cross-platform snapshot reports', () {
      final capability = _capability();
      expect(
        () => SteganographyPlatformCapabilitySnapshot(
          platform: SteganographyRuntimePlatform.windows,
          status: SteganographyPlatformCapabilitySnapshotStatus.ready,
          capabilities: <SteganographyPlatformCodecCapability>[
            capability,
            capability,
          ],
        ),
        throwsArgumentError,
      );
      expect(
        () => SteganographyPlatformCapabilitySnapshot(
          platform: SteganographyRuntimePlatform.android,
          status: SteganographyPlatformCapabilitySnapshotStatus.ready,
          capabilities: <SteganographyPlatformCodecCapability>[capability],
        ),
        throwsArgumentError,
      );
    });
  });
}

void _testPlatformCapabilityRegistry() {
  group('platform capability registry', () {
    _registerReporterOverlapTest();
    _registerReporterFailureTest();
    _registerReporterTimeoutAndForgeryTest();
  });
}

void _registerReporterOverlapTest() {
  test('rejects overlapping codec reporters but permits disjoint hosts', () {
    final windows = _FakeReporter(
      reporterId: 'windows-codec',
      platforms: const <SteganographyRuntimePlatform>{
        SteganographyRuntimePlatform.windows,
      },
    );
    final android = _FakeReporter(
      reporterId: 'android-codec',
      platforms: const <SteganographyRuntimePlatform>{
        SteganographyRuntimePlatform.android,
      },
    );
    expect(
      () => SteganographyPlatformCapabilityRegistry(<_FakeReporter>[
        windows,
        _FakeReporter(reporterId: 'duplicate-windows'),
      ]),
      throwsArgumentError,
    );
    expect(
      () => SteganographyPlatformCapabilityRegistry(<_FakeReporter>[
        windows,
        android,
      ]),
      returnsNormally,
    );
  });
}

void _registerReporterFailureTest() {
  test(
    'preserves healthy codecs and fails closed for reporter errors',
    () async {
      const failedCodec = SteganographyCarrierCodecId('failed-codec');
      final registry = SteganographyPlatformCapabilityRegistry(
        <SteganographyPlatformCodecCapabilityReporter>[
          _FakeReporter(reporterId: 'healthy'),
          _FakeReporter(
            reporterId: 'failed',
            codecId: failedCodec,
            inspectCallback: (_) => throw StateError('platform channel failed'),
          ),
        ],
      );

      final snapshot = await registry.report(_windowsRequest());

      expect(
        snapshot.status,
        SteganographyPlatformCapabilitySnapshotStatus.degraded,
      );
      expect(
        snapshot
            .capabilityFor(_codecId)!
            .supports(SteganographyCarrierOperation.embed),
        isTrue,
      );
      expect(
        snapshot
            .capabilityFor(failedCodec)!
            .supportFor(SteganographyCarrierOperation.embed)
            .detailCode,
        'platform-capability-reporter-failed',
      );
    },
  );
}

void _registerReporterTimeoutAndForgeryTest() {
  test('bounds silent reporters and rejects forged identities', () async {
    var now = 1000;
    final silent = Completer<SteganographyPlatformCodecCapability>();
    final timeoutRegistry = SteganographyPlatformCapabilityRegistry(
      <SteganographyPlatformCodecCapabilityReporter>[
        _FakeReporter(
          reporterId: 'silent',
          inspectCallback: (_) => silent.future,
        ),
      ],
      clockMicros: () => now,
    );
    final timeoutFuture = timeoutRegistry.report(
      SteganographyPlatformCapabilityRequest(
        platform: SteganographyRuntimePlatform.windows,
        deadlineEpochMicros: 2000,
      ),
    );
    now = 2000;
    final timedOut = await timeoutFuture;
    expect(
      timedOut
          .capabilityFor(_codecId)!
          .supportFor(SteganographyCarrierOperation.reveal)
          .detailCode,
      'platform-capability-reporter-failed',
    );

    final forged = SteganographyPlatformCapabilityRegistry(
      <SteganographyPlatformCodecCapabilityReporter>[
        _FakeReporter(
          reporterId: 'forged',
          inspectCallback: (request) async => _capability(
            platform: request.platform,
            codecId: const SteganographyCarrierCodecId('wrong-codec'),
          ),
        ),
      ],
    );
    final forgedSnapshot = await forged.report(_windowsRequest());
    expect(
      forgedSnapshot
          .capabilityFor(_codecId)!
          .supportFor(SteganographyCarrierOperation.capacity)
          .detailCode,
      'platform-capability-invalid-report',
    );
  });
}

void _testCurrentPlatformReporting() {
  group('current platform capability reporting', () {
    test('maps only one native target flag and rejects web or ambiguity', () {
      expect(
        _platformForFlags(isWindows: true),
        SteganographyRuntimePlatform.windows,
      );
      expect(
        _platformForFlags(isAndroid: true),
        SteganographyRuntimePlatform.android,
      );
      expect(_platformForFlags(isIOS: true), SteganographyRuntimePlatform.ios);
      expect(
        _platformForFlags(isMacOS: true),
        SteganographyRuntimePlatform.macos,
      );
      expect(_platformForFlags(), SteganographyRuntimePlatform.unsupported);
      expect(
        _platformForFlags(isWeb: true, isWindows: true),
        SteganographyRuntimePlatform.unsupported,
      );
      expect(
        _platformForFlags(isWindows: true, isAndroid: true),
        SteganographyRuntimePlatform.unsupported,
      );
    });

    test('reports installed codecs and explicit robust-video status', () async {
      final probeIds = SteganographyCurrentCarrierRegistry.codecIds.toSet();
      final operationIds = SteganographyCurrentCarrierOperationRegistry.codecIds
          .toSet();
      expect(probeIds, operationIds);

      for (final platform in <SteganographyRuntimePlatform>[
        SteganographyRuntimePlatform.windows,
        SteganographyRuntimePlatform.android,
        SteganographyRuntimePlatform.ios,
        SteganographyRuntimePlatform.macos,
      ]) {
        final snapshot =
            await SteganographyCurrentPlatformCapabilityRegistry.report(
              platform: platform,
            );
        expect(
          snapshot.status,
          SteganographyPlatformCapabilitySnapshotStatus.ready,
        );
        expect(snapshot.codecIds.toSet(), <SteganographyCarrierCodecId>{
          ...probeIds,
          SteganographyCarrierCodecId.robustMp4LumaQimV1,
        });
        for (final capability in snapshot.capabilitiesById.values) {
          if (capability.codecId ==
              SteganographyCarrierCodecId.robustMp4LumaQimV1) {
            for (final operation in SteganographyCarrierOperation.values) {
              expect(capability.supports(operation), isFalse);
              expect(capability.supportFor(operation).detailCode, isNotEmpty);
            }
            continue;
          }
          final unsupported =
              capability.codecId == SteganographyCarrierCodecId.jpegDctMatrixV1
              ? const <SteganographyCarrierOperation>{
                  SteganographyCarrierOperation.sanitize,
                }
              : const <SteganographyCarrierOperation>{};
          for (final operation in SteganographyCarrierOperation.values) {
            expect(
              capability.supports(operation),
              !unsupported.contains(operation),
            );
          }
          expect(capability.outputProfileIds, isNotEmpty);
        }
      }
    });

    test('reports no codecs for unsupported hosts', () async {
      final snapshot =
          await SteganographyCurrentPlatformCapabilityRegistry.report(
            platform: SteganographyRuntimePlatform.unsupported,
          );
      expect(
        snapshot.status,
        SteganographyPlatformCapabilitySnapshotStatus.unsupported,
      );
      expect(snapshot.codecIds, isEmpty);
    });
  });
}

void _testCarrierCapabilityResolver() {
  group('carrier platform capability resolver', () {
    _registerMissingRuntimeBackendTest();
    _registerCapabilityNarrowingTest();
    _registerOutputProfileResolutionTest();
    _registerNonMatchResolutionTest();
  });
}

void _registerMissingRuntimeBackendTest() {
  test('disables every operation when the runtime backend is absent', () {
    final resolved = SteganographyCarrierCapabilityResolver.resolve(
      _routingMatch(),
      SteganographyPlatformCapabilitySnapshot(
        platform: SteganographyRuntimePlatform.windows,
        status: SteganographyPlatformCapabilitySnapshotStatus.ready,
        capabilities: const <SteganographyPlatformCodecCapability>[],
      ),
    ) as SteganographyCarrierRoutingMatch;

    for (final operation in SteganographyCarrierOperation.values) {
      final support = resolved.match.capabilities.supportFor(operation);
      expect(support.isSupported, isFalse);
      expect(
        support.reason,
        SteganographyCarrierUnavailableReason.platformUnavailable,
      );
    }
  });
}

void _registerCapabilityNarrowingTest() {
  test('only narrows source decisions, profiles, and payload ceilings', () {
    final sourceOperations = _operations(
      unavailable: const <SteganographyCarrierOperation>{
        SteganographyCarrierOperation.sanitize,
      },
      unavailableReason:
          SteganographyCarrierUnavailableReason.missingRequiredStructure,
      unavailableDetailCode: 'source-cannot-sanitize',
    );
    final runtime = _capability(
      operations: _operations(
        unavailable: const <SteganographyCarrierOperation>{
          SteganographyCarrierOperation.embed,
        },
        unavailableReason: SteganographyCarrierUnavailableReason.policyDisabled,
        unavailableDetailCode: 'runtime-embed-disabled',
      ),
      maximumPayloadBytes: 64,
    );
    final resolved = SteganographyCarrierCapabilityResolver.resolve(
      _routingMatch(operations: sourceOperations, maximumPayloadBytes: 128),
      _snapshot(runtime),
    ) as SteganographyCarrierRoutingMatch;
    final capabilities = resolved.match.capabilities;

    expect(
      capabilities.supports(SteganographyCarrierOperation.capacity),
      isTrue,
    );
    expect(
      capabilities.supportFor(SteganographyCarrierOperation.embed).reason,
      SteganographyCarrierUnavailableReason.policyDisabled,
    );
    expect(capabilities.supports(SteganographyCarrierOperation.reveal), isTrue);
    expect(
      capabilities.supportFor(SteganographyCarrierOperation.sanitize).reason,
      SteganographyCarrierUnavailableReason.missingRequiredStructure,
    );
    expect(capabilities.maximumPayloadBytes, 64);
  });
}

void _registerOutputProfileResolutionTest() {
  test('requires the platform to advertise the exact output profile', () {
    final runtime = _capability(
      outputProfileIds: <SteganographyCarrierOutputProfileId>{
        SteganographyCarrierOutputProfileId('different-profile'),
      },
    );
    final resolved = SteganographyCarrierCapabilityResolver.resolve(
      _routingMatch(),
      _snapshot(runtime),
    ) as SteganographyCarrierRoutingMatch;

    expect(
      resolved.match.capabilities.supports(
        SteganographyCarrierOperation.capacity,
      ),
      isTrue,
    );
    expect(
      resolved.match.capabilities
          .supportFor(SteganographyCarrierOperation.embed)
          .detailCode,
      'platform-output-profile-unavailable',
    );
    expect(
      resolved.match.capabilities
          .supportFor(SteganographyCarrierOperation.sanitize)
          .detailCode,
      'platform-output-profile-unavailable',
    );
  });
}

void _registerNonMatchResolutionTest() {
  test('leaves no-match and rejection routing results untouched', () {
    final noMatch = SteganographyCarrierRoutingNoMatch(
      attemptedCodecIds: const <SteganographyCarrierCodecId>[_codecId],
      inspectedBytes: 8,
      inspectedStructureEntries: 0,
    );
    expect(
      SteganographyCarrierCapabilityResolver.resolve(
        noMatch,
        SteganographyPlatformCapabilitySnapshot.unsupported(),
      ),
      same(noMatch),
    );
  });
}

const SteganographyCarrierCodecId _codecId = SteganographyCarrierCodecId(
  'platform-test-codec',
);
const SteganographyPlatformBackendId _backendId =
    SteganographyPlatformBackendId('platform-test-backend');
const SteganographyCarrierOutputProfileId _profileId =
    SteganographyCarrierOutputProfileId('platform-test-output');

SteganographyPlatformCapabilityRequest _windowsRequest() {
  return SteganographyPlatformCapabilityRequest(
    platform: SteganographyRuntimePlatform.windows,
  );
}

SteganographyRuntimePlatform _platformForFlags({
  bool isWeb = false,
  bool isWindows = false,
  bool isAndroid = false,
  bool isIOS = false,
  bool isMacOS = false,
}) {
  return SteganographyCurrentPlatformCapabilityRegistry.platformForFlags(
    isWeb: isWeb,
    isWindows: isWindows,
    isAndroid: isAndroid,
    isIOS: isIOS,
    isMacOS: isMacOS,
  );
}

SteganographyPlatformCodecCapability _capability({
  SteganographyRuntimePlatform platform = SteganographyRuntimePlatform.windows,
  SteganographyCarrierCodecId codecId = _codecId,
  Map<SteganographyCarrierOperation, SteganographyCarrierOperationSupport>?
  operations,
  Set<SteganographyCarrierOutputProfileId>? outputProfileIds,
  int? maximumPayloadBytes,
}) {
  return SteganographyPlatformCodecCapability(
    platform: platform,
    codecId: codecId,
    backendId: _backendId,
    mediaKinds: const <ToolboxSteganographyMediaKind>{
      ToolboxSteganographyMediaKind.image,
    },
    operations: operations ?? _operations(),
    outputProfileIds:
        outputProfileIds ?? <SteganographyCarrierOutputProfileId>{_profileId},
    maximumPayloadBytes: maximumPayloadBytes,
  );
}

Map<SteganographyCarrierOperation, SteganographyCarrierOperationSupport>
_operations({
  Set<SteganographyCarrierOperation> unavailable = const {},
  SteganographyCarrierUnavailableReason unavailableReason =
      SteganographyCarrierUnavailableReason.platformUnavailable,
  String unavailableDetailCode = 'operation-unavailable',
}) {
  return <SteganographyCarrierOperation, SteganographyCarrierOperationSupport>{
    for (final operation in SteganographyCarrierOperation.values)
      operation: unavailable.contains(operation)
          ? SteganographyCarrierOperationSupport.unavailable(
              unavailableReason,
              detailCode: unavailableDetailCode,
            )
          : const SteganographyCarrierOperationSupport.supported(),
  };
}

SteganographyPlatformCapabilitySnapshot _snapshot(
  SteganographyPlatformCodecCapability capability,
) {
  return SteganographyPlatformCapabilitySnapshot(
    platform: capability.platform,
    status: SteganographyPlatformCapabilitySnapshotStatus.ready,
    capabilities: <SteganographyPlatformCodecCapability>[capability],
  );
}

SteganographyCarrierRoutingMatch _routingMatch({
  Map<SteganographyCarrierOperation, SteganographyCarrierOperationSupport>?
  operations,
  int? maximumPayloadBytes,
}) {
  final match = SteganographyCarrierProbeMatch(
    codecId: _codecId,
    inspectedBytes: 32,
    inspectedStructureEntries: 2,
    metadata: SteganographyCarrierMetadata(
      mediaKind: ToolboxSteganographyMediaKind.image,
      detectedFormat: const SteganographyCarrierFormatId('test-image'),
      sourceBytes: 100,
      width: 10,
      height: 10,
    ),
    capabilities: SteganographyCarrierCapabilities(
      codecId: _codecId,
      mediaKind: ToolboxSteganographyMediaKind.image,
      operations: operations ?? _operations(),
      maxPayloadLayers: 2,
      signalDomain: const SteganographyCarrierSignalDomainId('test-signal'),
      robustness: SteganographyCarrierRobustness.fragile,
      outputProfile: SteganographyCarrierOutputProfile(
        id: _profileId,
        format: const SteganographyCarrierFormatId('test-output'),
        extension: 'png',
        encodingLabel: 'Test output',
        normalizesInput: true,
        lossy: false,
      ),
      maximumPayloadBytes: maximumPayloadBytes,
    ),
  );
  return SteganographyCarrierRoutingMatch(
    attemptedCodecIds: const <SteganographyCarrierCodecId>[_codecId],
    inspectedBytes: 32,
    inspectedStructureEntries: 2,
    match: match,
  );
}

final class _FakeReporter
    implements SteganographyPlatformCodecCapabilityReporter {
  _FakeReporter({
    required this.reporterId,
    this.codecId = _codecId,
    this.platforms = const <SteganographyRuntimePlatform>{
      SteganographyRuntimePlatform.windows,
    },
    this.inspectCallback,
  });

  final Future<SteganographyPlatformCodecCapability> Function(
    SteganographyPlatformCapabilityRequest request,
  )?
  inspectCallback;

  @override
  final String reporterId;

  @override
  final SteganographyCarrierCodecId codecId;

  final Set<SteganographyRuntimePlatform> platforms;
  @override
  SteganographyPlatformBackendId get backendId => _backendId;

  @override
  Set<ToolboxSteganographyMediaKind> get mediaKinds =>
      const <ToolboxSteganographyMediaKind>{
        ToolboxSteganographyMediaKind.image,
      };

  @override
  Set<SteganographyRuntimePlatform> get supportedPlatforms => platforms;

  @override
  Future<SteganographyPlatformCodecCapability> inspect(
    SteganographyPlatformCapabilityRequest request,
  ) async {
    final callback = inspectCallback;
    return callback == null
        ? _capability(platform: request.platform, codecId: codecId)
        : callback(request);
  }
}
