import 'package:flutter/foundation.dart';

import '../../../features/steganography/infrastructure/steganography_security_work.dart';
import '../../../features/steganography/infrastructure/steganography_workers.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import '../../../services/toolbox_steganography_service.dart';
import '../../shared/native_crypto_credential_coordinator.dart';
import 'steganography_prepared_stage_ports.dart';

typedef SteganographyRevealOperationValidator = void Function();
typedef SteganographyLocatorCostConfirmation = Future<bool> Function(
  ToolboxSteganographyLocatorReadPlan plan,
);
typedef SteganographyLocatorCredentialAcquirer =
    Future<NativeCryptoCredentialResult> Function(
      ToolboxSteganographyLocatorReadPlan plan,
    );

final class SteganographyPreparedRevealConfig {
  const SteganographyPreparedRevealConfig({
    required this.mediaKind,
    required this.hiddenLayer,
    required this.keyFileBytes,
    required this.decodedPixelReservation,
    required this.estimatedBlockBytes,
    required this.operationEpoch,
    required this.cancellation,
    required this.admissionController,
    required this.stageRunner,
    required this.ownedCopiesRunner,
    required this.confirmLocatorCost,
    required this.acquireCredential,
    required this.validateCurrent,
    this.reportWorkspace,
  });

  final ToolboxSteganographyMediaKind mediaKind;
  final bool hiddenLayer;
  final Uint8List? keyFileBytes;
  final int decodedPixelReservation;
  final int estimatedBlockBytes;
  final int operationEpoch;
  final ToolboxSecurityWorkCancellationToken cancellation;
  final ToolboxSecurityWorkAdmissionController admissionController;
  final SteganographyPreparedStageRunner stageRunner;
  final SteganographyOwnedCopiesRunner ownedCopiesRunner;
  final SteganographyLocatorCostConfirmation confirmLocatorCost;
  final SteganographyLocatorCredentialAcquirer acquireCredential;
  final SteganographyRevealOperationValidator validateCurrent;
  final ValueChanged<CryptoNativeMemoryProtection>? reportWorkspace;
}

final class SteganographyPreparedRevealExtraction {
  const SteganographyPreparedRevealExtraction({
    required this.prepared,
    required this.locatorStrength,
    required this.credential,
  });

  final ToolboxSteganographyPreparedReveal prepared;
  final ToolboxSteganographyLocatorStrength locatorStrength;
  final CryptoNativeCredentialHandle? credential;

  void wipe() {
    prepared.wipe();
    credential?.dispose();
  }
}

/// Coordinates inspect, locator derivation and envelope extraction stages.
final class SteganographyPreparedRevealController {
  const SteganographyPreparedRevealController();

  Future<SteganographyPreparedRevealExtraction?> run({
    required SteganographyPreparedRevealConfig config,
    required Uint8List source,
  }) {
    return _runCore(
      config: config,
      carrierBytes: source.length,
      inspect: (spec) => _inspect(config, source, spec),
      extract: (plan, locator, spec) =>
          _extract(config, source, plan, locator, spec),
    );
  }

  Future<SteganographyPreparedRevealExtraction?> runFilePath({
    required SteganographyPreparedRevealConfig config,
    required String sourcePath,
    required int sourceBytes,
  }) {
    return _runCore(
      config: config,
      carrierBytes: sourceBytes,
      inspect: (spec) => _inspectFilePath(config, sourcePath, spec),
      extract: (plan, locator, spec) =>
          _extractFilePath(config, sourcePath, plan, locator, spec),
    );
  }

  Future<SteganographyPreparedRevealExtraction?> _runCore({
    required SteganographyPreparedRevealConfig config,
    required int carrierBytes,
    required Future<ToolboxSteganographyLocatorReadPlan> Function(
      ToolboxSecurityWorkSpec spec,
    )
    inspect,
    required Future<ToolboxSteganographyPreparedReveal> Function(
      ToolboxSteganographyLocatorReadPlan plan,
      ToolboxSteganographyPreparedLocator locator,
      ToolboxSecurityWorkSpec spec,
    )
    extract,
  }) async {
    final inspectSpec = _inspectSpec(config, carrierBytes);
    validateStegoPermanentFit(
      config.admissionController,
      <ToolboxSecurityWorkSpec>[inspectSpec],
    );
    ToolboxSteganographyLocatorReadPlan? plan;
    ToolboxSteganographyPreparedLocator? locator;
    NativeCryptoCredentialResult? acquiredCredential;
    var retainCredential = false;
    try {
      plan = await inspect(inspectSpec);
      if (!await config.confirmLocatorCost(plan)) {
        return null;
      }
      config.validateCurrent();
      acquiredCredential = await config.acquireCredential(plan);
      if (!acquiredCredential.accepted) {
        return null;
      }
      config.validateCurrent();
      final credential = acquiredCredential.credential;
      final specs = _buildPostInspectionSpecs(
        config,
        plan,
        carrierBytes,
        credential,
      );
      validateStegoPermanentFit(
        config.admissionController,
        <ToolboxSecurityWorkSpec>[specs.locator, specs.extract],
      );
      locator = await _deriveLocator(config, plan, credential, specs.locator);
      config.validateCurrent();
      config.reportWorkspace?.call(locator.workspaceProtection);
      final prepared = await extract(plan, locator, specs.extract);
      final extraction = SteganographyPreparedRevealExtraction(
        prepared: prepared,
        locatorStrength: plan.locatorStrength,
        credential: credential,
      );
      retainCredential = true;
      return extraction;
    } finally {
      plan?.wipe();
      locator?.wipe();
      if (!retainCredential) {
        acquiredCredential?.dispose();
      }
    }
  }

  ToolboxSecurityWorkSpec _inspectSpec(
    SteganographyPreparedRevealConfig config,
    int carrierBytes,
  ) {
    return buildStegoWorkSpec(
      operationId: nextStegoAdmissionOperationId('reveal-inspect'),
      stage: StegoSecurityWorkStage.inspectCarrier,
      inputBytes: 0,
      outputBytes: 0,
      carrierBytes: carrierBytes,
      decodedPixelBytes: config.decodedPixelReservation,
      keyFileBytes: 0,
      kdfMemoryBytes: 0,
      retainedWebKdfBytes: 0,
    );
  }

  _RevealPostInspectionSpecs _buildPostInspectionSpecs(
    SteganographyPreparedRevealConfig config,
    ToolboxSteganographyLocatorReadPlan plan,
    int carrierBytes,
    CryptoNativeCredentialHandle? credential,
  ) {
    final locatorKdf =
        plan.locatorStrength.cryptoStrength.argon2WorkingMemoryBytes;
    final locator = buildStegoWorkSpec(
      operationId: nextStegoAdmissionOperationId(
        config.hiddenLayer ? 'reveal-hidden-locator' : 'reveal-cover-locator',
      ),
      stage: StegoSecurityWorkStage.locatorKdf,
      inputBytes: credential?.utf8Length ?? 0,
      outputBytes: 0,
      carrierBytes: 0,
      decodedPixelBytes: 0,
      keyFileBytes: config.keyFileBytes?.length ?? 0,
      kdfMemoryBytes: locatorKdf,
      retainedWebKdfBytes: 0,
    );
    final extract = buildStegoWorkSpec(
      operationId: nextStegoAdmissionOperationId('reveal-extract'),
      stage: StegoSecurityWorkStage.extractEnvelope,
      inputBytes: 0,
      outputBytes: config.estimatedBlockBytes,
      carrierBytes: carrierBytes,
      decodedPixelBytes: config.decodedPixelReservation,
      keyFileBytes: 0,
      kdfMemoryBytes: 0,
      retainedWebKdfBytes: kIsWeb ? locatorKdf : 0,
    );
    return _RevealPostInspectionSpecs(locator: locator, extract: extract);
  }

  Future<ToolboxSteganographyLocatorReadPlan> _inspect(
    SteganographyPreparedRevealConfig config,
    Uint8List source,
    ToolboxSecurityWorkSpec spec,
  ) {
    return config.stageRunner<ToolboxSteganographyLocatorReadPlan>(
      spec: spec,
      operationEpoch: config.operationEpoch,
      cancellation: config.cancellation,
      disposeCancelledResult: (result) => result.wipe(),
      body: () => config.ownedCopiesRunner<ToolboxSteganographyLocatorReadPlan>(
        <Uint8List?>[source],
        (copies) => compute(
          runStegoInspectReveal,
          SteganographyInspectRevealRequest(
            mediaKind: config.mediaKind,
            carrierBytes: copies[0]!,
          ),
        ),
      ),
    );
  }

  Future<ToolboxSteganographyPreparedLocator> _deriveLocator(
    SteganographyPreparedRevealConfig config,
    ToolboxSteganographyLocatorReadPlan plan,
    CryptoNativeCredentialHandle? credential,
    ToolboxSecurityWorkSpec spec,
  ) {
    return config.stageRunner<ToolboxSteganographyPreparedLocator>(
      spec: spec,
      operationEpoch: config.operationEpoch,
      cancellation: config.cancellation,
      disposeCancelledResult: (result) => result.wipe(),
      body: () => config.ownedCopiesRunner<ToolboxSteganographyPreparedLocator>(
        <Uint8List?>[config.keyFileBytes],
        (copies) => Future<ToolboxSteganographyPreparedLocator>.value(
          runStegoDeriveRevealLocator(
            SteganographyDeriveRevealLocatorRequest(
              plan: plan,
              credential: credential,
              keyFileBytes: copies[0],
              hiddenLayer: config.hiddenLayer,
            ),
          ),
        ),
      ),
    );
  }

  Future<ToolboxSteganographyPreparedReveal> _extract(
    SteganographyPreparedRevealConfig config,
    Uint8List source,
    ToolboxSteganographyLocatorReadPlan plan,
    ToolboxSteganographyPreparedLocator locator,
    ToolboxSecurityWorkSpec spec,
  ) {
    return config.stageRunner<ToolboxSteganographyPreparedReveal>(
      spec: spec,
      operationEpoch: config.operationEpoch,
      cancellation: config.cancellation,
      disposeCancelledResult: (result) => result.wipe(),
      body: () => config.ownedCopiesRunner<ToolboxSteganographyPreparedReveal>(
        <Uint8List?>[source],
        (copies) => Future<ToolboxSteganographyPreparedReveal>.value(
          runStegoExtractPrepared(
            SteganographyExtractPreparedRequest(
              mediaKind: config.mediaKind,
              carrierBytes: copies[0]!,
              plan: plan,
              locator: locator,
            ),
          ),
        ),
      ),
    );
  }

  Future<ToolboxSteganographyLocatorReadPlan> _inspectFilePath(
    SteganographyPreparedRevealConfig config,
    String sourcePath,
    ToolboxSecurityWorkSpec spec,
  ) {
    return config.stageRunner<ToolboxSteganographyLocatorReadPlan>(
      spec: spec,
      operationEpoch: config.operationEpoch,
      cancellation: config.cancellation,
      disposeCancelledResult: (result) => result.wipe(),
      body: () => ToolboxSteganographyService().inspectIsoBmffFileRevealLocator(
        sourcePath: sourcePath,
        mediaKind: config.mediaKind,
        checkpoint: () => _validateCancellation(config),
      ),
    );
  }

  Future<ToolboxSteganographyPreparedReveal> _extractFilePath(
    SteganographyPreparedRevealConfig config,
    String sourcePath,
    ToolboxSteganographyLocatorReadPlan plan,
    ToolboxSteganographyPreparedLocator locator,
    ToolboxSecurityWorkSpec spec,
  ) {
    return config.stageRunner<ToolboxSteganographyPreparedReveal>(
      spec: spec,
      operationEpoch: config.operationEpoch,
      cancellation: config.cancellation,
      disposeCancelledResult: (result) => result.wipe(),
      body: () =>
          ToolboxSteganographyService().extractPreparedRevealFromIsoBmffFile(
            sourcePath: sourcePath,
            mediaKind: config.mediaKind,
            plan: plan,
            locator: locator,
            checkpoint: () => _validateCancellation(config),
          ),
    );
  }

  void _validateCancellation(SteganographyPreparedRevealConfig config) {
    if (config.cancellation.isCancelled) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    config.validateCurrent();
  }
}

final class _RevealPostInspectionSpecs {
  const _RevealPostInspectionSpecs({
    required this.locator,
    required this.extract,
  });

  final ToolboxSecurityWorkSpec locator;
  final ToolboxSecurityWorkSpec extract;
}
