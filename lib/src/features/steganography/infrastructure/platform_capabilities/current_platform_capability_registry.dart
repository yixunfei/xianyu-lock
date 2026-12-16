import 'dart:io';

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:meta/meta.dart';

import '../../../../services/crypto_native/crypto_native_jpeg_probe.dart';

import '../../application/steganography_platform_capability_ports.dart';
import '../../application/steganography_platform_capability_registry.dart';
import '../../domain/steganography_carrier_models.dart';
import '../../domain/steganography_models.dart';
import '../../domain/steganography_platform_capability_models.dart';
import '../carrier_registry/current_carrier_operation_registry.dart';
import '../carrier_registry/current_carrier_registry.dart';
import '../platform_media/android_media_capability_reporter.dart';
import '../platform_media/unavailable_robust_video_capability_reporter.dart';

/// Truthful runtime reporting for installed backends and explicit fail-closed
/// reports for robust-video adapters that have not passed their native gates.
abstract final class SteganographyCurrentPlatformCapabilityRegistry {
  static final SteganographyPlatformCapabilityRegistry _registry =
      _buildRegistry();

  static SteganographyRuntimePlatform get currentPlatform {
    return platformForFlags(
      isWeb: kIsWeb,
      isWindows: Platform.isWindows,
      isAndroid: Platform.isAndroid,
      isIOS: Platform.isIOS,
      isMacOS: Platform.isMacOS,
    );
  }

  static Future<SteganographyPlatformCapabilitySnapshot> report({
    SteganographyRuntimePlatform? platform,
    int? deadlineEpochMicros,
  }) {
    return _registry.report(
      SteganographyPlatformCapabilityRequest(
        platform: platform ?? currentPlatform,
        deadlineEpochMicros: deadlineEpochMicros,
      ),
    );
  }

  @visibleForTesting
  static SteganographyRuntimePlatform platformForFlags({
    required bool isWeb,
    required bool isWindows,
    required bool isAndroid,
    required bool isIOS,
    required bool isMacOS,
  }) {
    if (isWeb) {
      return SteganographyRuntimePlatform.unsupported;
    }
    final matches = <SteganographyRuntimePlatform>[
      if (isWindows) SteganographyRuntimePlatform.windows,
      if (isAndroid) SteganographyRuntimePlatform.android,
      if (isIOS) SteganographyRuntimePlatform.ios,
      if (isMacOS) SteganographyRuntimePlatform.macos,
    ];
    return matches.length == 1
        ? matches.single
        : SteganographyRuntimePlatform.unsupported;
  }

  static SteganographyPlatformCapabilityRegistry _buildRegistry() {
    final probeCodecIds = SteganographyCurrentCarrierRegistry.codecIds.toSet();
    final operationCodecIds = SteganographyCurrentCarrierOperationRegistry
        .codecIds
        .toSet();
    if (probeCodecIds.length != operationCodecIds.length ||
        !probeCodecIds.containsAll(operationCodecIds)) {
      throw StateError(
        'Current carrier probe and operation registries differ.',
      );
    }
    return SteganographyPlatformCapabilityRegistry(
      <SteganographyPlatformCodecCapabilityReporter>[
        _CurrentDartCodecReporter(
          reporterId: 'current-raster-lsb-v1',
          codecId: SteganographyCarrierCodecId.rasterLsbV1,
          mediaKind: ToolboxSteganographyMediaKind.image,
          outputProfileId: const SteganographyCarrierOutputProfileId(
            'png-lsb-v1',
          ),
        ),
        _CurrentDartCodecReporter(
          reporterId: 'current-jpeg-dct-matrix-v1',
          codecId: SteganographyCarrierCodecId.jpegDctMatrixV1,
          mediaKind: ToolboxSteganographyMediaKind.image,
          outputProfileId: const SteganographyCarrierOutputProfileId(
            'jpeg-dct-matrix-v1',
          ),
          backendId: SteganographyPlatformBackendId.nativeRustCoefficient,
          requiresJpegCodec: true,
          unavailableOperations: const <SteganographyCarrierOperation>{
            SteganographyCarrierOperation.sanitize,
          },
        ),
        _CurrentDartCodecReporter(
          reporterId: 'current-pcm-wav-lsb-v1',
          codecId: SteganographyCarrierCodecId.pcmWavLsbV1,
          mediaKind: ToolboxSteganographyMediaKind.audio,
          outputProfileId: const SteganographyCarrierOutputProfileId(
            'wav-pcm-lsb-v1',
          ),
        ),
        _CurrentDartCodecReporter(
          reporterId: 'current-iso-bmff-audio-free-lsb-v1',
          codecId: SteganographyCarrierCodecId.isoBmffAudioFreeLsbV1,
          mediaKind: ToolboxSteganographyMediaKind.audio,
          outputProfileId: const SteganographyCarrierOutputProfileId(
            'iso-bmff-audio-free-lsb-v1',
          ),
        ),
        _CurrentDartCodecReporter(
          reporterId: 'current-iso-bmff-video-free-lsb-v1',
          codecId: SteganographyCarrierCodecId.isoBmffVideoFreeLsbV1,
          mediaKind: ToolboxSteganographyMediaKind.video,
          outputProfileId: const SteganographyCarrierOutputProfileId(
            'iso-bmff-video-free-lsb-v1',
          ),
        ),
        SteganographyAndroidMediaCapabilityReporter(),
        SteganographyUnavailableRobustVideoCapabilityReporter(
          reporterId: 'windows-robust-video-media-stack-v1',
          platform: SteganographyRuntimePlatform.windows,
          backendId: SteganographyPlatformBackendId.windowsMediaFoundation,
          detailCode: 'robust-video-windows-backend-incomplete',
        ),
        SteganographyUnavailableRobustVideoCapabilityReporter(
          reporterId: 'ios-robust-video-media-stack-v1',
          platform: SteganographyRuntimePlatform.ios,
          backendId: SteganographyPlatformBackendId.appleAvFoundation,
          detailCode: 'robust-video-ios-backend-incomplete',
        ),
        SteganographyUnavailableRobustVideoCapabilityReporter(
          reporterId: 'macos-robust-video-media-stack-v1',
          platform: SteganographyRuntimePlatform.macos,
          backendId: SteganographyPlatformBackendId.appleAvFoundation,
          detailCode: 'robust-video-macos-backend-incomplete',
        ),
      ],
    );
  }
}

final class _CurrentDartCodecReporter
    implements SteganographyPlatformCodecCapabilityReporter {
  const _CurrentDartCodecReporter({
    required this.reporterId,
    required this.codecId,
    required this.mediaKind,
    required this.outputProfileId,
    this.backendId = SteganographyPlatformBackendId.dartBoundedBytes,
    this.requiresJpegCodec = false,
    this.unavailableOperations = const <SteganographyCarrierOperation>{},
  });

  @override
  final String reporterId;

  @override
  final SteganographyCarrierCodecId codecId;

  final ToolboxSteganographyMediaKind mediaKind;
  final SteganographyCarrierOutputProfileId outputProfileId;

  @override
  final SteganographyPlatformBackendId backendId;

  final bool requiresJpegCodec;
  final Set<SteganographyCarrierOperation> unavailableOperations;

  @override
  Set<ToolboxSteganographyMediaKind> get mediaKinds =>
      <ToolboxSteganographyMediaKind>{mediaKind};

  @override
  Set<SteganographyRuntimePlatform> get supportedPlatforms => _targetPlatforms;

  @override
  Future<SteganographyPlatformCodecCapability> inspect(
    SteganographyPlatformCapabilityRequest request,
  ) async {
    if (!_targetPlatforms.contains(request.platform)) {
      throw StateError('Current Dart carrier backend is unavailable.');
    }
    if (requiresJpegCodec && !CryptoNativeJpegProbe.isCodecSupported) {
      return SteganographyPlatformCodecCapability.unavailable(
        platform: request.platform,
        codecId: codecId,
        backendId: backendId,
        mediaKinds: mediaKinds,
        detailCode: 'jpeg-native-codec-unavailable',
      );
    }
    return SteganographyPlatformCodecCapability(
      platform: request.platform,
      codecId: codecId,
      backendId: backendId,
      mediaKinds: mediaKinds,
      operations:
          <SteganographyCarrierOperation, SteganographyCarrierOperationSupport>{
            for (final operation in SteganographyCarrierOperation.values)
              operation: unavailableOperations.contains(operation)
                  ? const SteganographyCarrierOperationSupport.unavailable(
                      SteganographyCarrierUnavailableReason.policyDisabled,
                      detailCode: 'codec-operation-policy-disabled',
                    )
                  : const SteganographyCarrierOperationSupport.supported(),
          },
      outputProfileIds: <SteganographyCarrierOutputProfileId>{outputProfileId},
    );
  }
}

const Set<SteganographyRuntimePlatform> _targetPlatforms =
    <SteganographyRuntimePlatform>{
      SteganographyRuntimePlatform.windows,
      SteganographyRuntimePlatform.android,
      SteganographyRuntimePlatform.ios,
      SteganographyRuntimePlatform.macos,
    };
