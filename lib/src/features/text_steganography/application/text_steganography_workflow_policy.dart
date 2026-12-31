import '../domain/text_steganography_application_models.dart';
import '../domain/text_steganography_models.dart';
import 'text_steganography_ports.dart';
import 'text_steganography_failure_mapper.dart';
import 'text_steganography_session.dart';

abstract final class TextSteganographyWorkflowPolicy {
  static TextSteganographyPublicState applyProfile(
    TextSteganographyPublicState state,
    TextSteganographyProfileId profile,
  ) {
    return TextSteganographyPublicState(
      profile: profile,
      mode: state.mode,
      bucket: state.bucket,
      poolBudget: state.poolBudget,
      requiredCarriers: state.mode == TextSteganographyMode.encode
          ? profile.minimumCarriers(state.bucket)
          : profile.minimumCarriersForPayload(0),
      nativeOperationActive: state.nativeOperationActive,
    );
  }

  static TextSteganographyPublicState clearCarrierPool(
    TextSteganographyPublicState state,
  ) {
    return TextSteganographyPublicState(
      profile: state.profile,
      mode: state.mode,
      bucket: state.bucket,
      poolBudget: state.poolBudget,
      requiredCarriers: state.mode == TextSteganographyMode.encode
          ? state.profile.minimumCarriers(state.bucket)
          : state.profile.minimumCarriersForPayload(0),
      nativeOperationActive: state.nativeOperationActive,
    );
  }

  static TextSteganographyPublicState applyLifecycleInactive(
    TextSteganographyPublicState state, {
    required bool hasCarriers,
  }) {
    return state.copyWith(
      requiredCarriers: state.mode == TextSteganographyMode.encode
          ? state.profile.minimumCarriers(state.bucket)
          : state.profile.minimumCarriersForPayload(0),
      stage: hasCarriers
          ? TextSteganographyWorkflowStage.ready
          : TextSteganographyWorkflowStage.idle,
      jobPhase: null,
      progress: null,
      eligibleCarriers: 0,
      encodedOutputAvailable: false,
      decodedPayloadAvailable: false,
      failure: null,
      nativeErrorCode: null,
    );
  }

  static TextSteganographyPublicState applyConfiguration(
    TextSteganographyPublicState state, {
    required TextSteganographyMode mode,
    required TextSteganographyBucket bucket,
    required bool hasCarriers,
  }) {
    return state.copyWith(
      mode: mode,
      bucket: bucket,
      stage: hasCarriers
          ? TextSteganographyWorkflowStage.ready
          : TextSteganographyWorkflowStage.idle,
      jobPhase: null,
      progress: null,
      requiredCarriers: mode == TextSteganographyMode.encode
          ? state.profile.minimumCarriers(bucket)
          : state.profile.minimumCarriersForPayload(0),
      eligibleCarriers: 0,
      encodedOutputAvailable: false,
      decodedPayloadAvailable: false,
      failure: null,
      nativeErrorCode: null,
    );
  }

  static TextSteganographyPublicState beginImport(
    TextSteganographyPublicState state, {
    required String displayName,
  }) {
    return state.copyWith(
      requiredCarriers: state.mode == TextSteganographyMode.encode
          ? state.profile.minimumCarriers(state.bucket)
          : state.profile.minimumCarriersForPayload(0),
      stage: TextSteganographyWorkflowStage.importing,
      sourceName: displayName,
      sourceBytes: 0,
      carrierCount: 0,
      admittedCarrierCount: 0,
      passthroughCarrierCount: 0,
      oversizedCarrierCount: 0,
      compatibleCarrierCount: 0,
      carrierAdjustments: const TextSteganographyCarrierAdjustments(),
      jobPhase: null,
      progress: null,
      eligibleCarriers: 0,
      encodedOutputAvailable: false,
      decodedPayloadAvailable: false,
      failure: null,
      nativeErrorCode: null,
    );
  }

  static TextSteganographyPublicState completeImport(
    TextSteganographyPublicState state,
    TextSteganographyCarrierBatch batch,
    TextSteganographyCarrierAdmissionPlan plan,
  ) {
    if (plan.profile != state.profile) {
      throw StateError('Carrier admission profile does not match state.');
    }
    return state.copyWith(
      requiredCarriers: state.mode == TextSteganographyMode.encode
          ? state.profile.minimumCarriers(state.bucket)
          : state.profile.minimumCarriersForPayload(0),
      stage: TextSteganographyWorkflowStage.ready,
      sourceName: batch.displayName,
      sourceBytes: batch.sourceBytes,
      carrierCount: batch.carriers.length,
      poolBudget: batch.poolBudget,
      admittedCarrierCount: plan.admittedCount,
      passthroughCarrierCount: plan.passthroughCount,
      oversizedCarrierCount: batch.oversizedCarrierCount,
      compatibleCarrierCount: plan.compatibleCarrierCount,
      carrierAdjustments: batch.adjustments,
    );
  }

  static TextSteganographyPublicState beginOperation(
    TextSteganographyPublicState state, {
    required int requiredCarriers,
  }) {
    return state.copyWith(
      stage: TextSteganographyWorkflowStage.queued,
      nativeOperationActive: true,
      jobPhase: TextSteganographyJobPhase.queued,
      progress: null,
      requiredCarriers: requiredCarriers,
      eligibleCarriers: 0,
      encodedOutputAvailable: false,
      decodedPayloadAvailable: false,
      failure: null,
      nativeErrorCode: null,
    );
  }

  static TextSteganographyPublicState completeEncode(
    TextSteganographyPublicState state,
    TextSteganographyEncodeResult result,
  ) {
    return state.copyWith(
      stage: TextSteganographyWorkflowStage.succeeded,
      bucket: result.bucket,
      jobPhase: TextSteganographyJobPhase.complete,
      progress: 1.0,
      requiredCarriers: result.requiredCarriers,
      eligibleCarriers: result.eligibleCarriers,
      encodedOutputAvailable: true,
      failure: null,
      nativeErrorCode: null,
    );
  }

  static TextSteganographyPublicState completeDecode(
    TextSteganographyPublicState state,
    TextSteganographyDecodeResult result,
  ) {
    return state.copyWith(
      stage: TextSteganographyWorkflowStage.succeeded,
      bucket: result.bucket,
      jobPhase: TextSteganographyJobPhase.complete,
      progress: 1.0,
      requiredCarriers: result.requiredCarriers,
      decodedPayloadAvailable: true,
      failure: null,
      nativeErrorCode: null,
    );
  }

  static TextSteganographyFailureCode? validateEncode({
    required TextSteganographyPublicState state,
    required int payloadBytes,
    required int carrierCount,
    required TextSteganographyBucket bucket,
  }) {
    if (state.mode != TextSteganographyMode.encode ||
        state.nativeOperationActive ||
        state.stage == TextSteganographyWorkflowStage.importing) {
      return TextSteganographyFailureCode.nativeBusy;
    }
    if (payloadBytes > state.profile.maximumPayload(bucket)) {
      return TextSteganographyFailureCode.payloadTooLarge;
    }
    if (carrierCount <
        state.profile.minimumCarriersForPayload(payloadBytes, bucket: bucket)) {
      return TextSteganographyFailureCode.insufficientCarrierCount;
    }
    return null;
  }

  static TextSteganographyFailureCode? validateDecode({
    required TextSteganographyPublicState state,
    required int carrierCount,
  }) {
    if (state.mode != TextSteganographyMode.decode ||
        state.nativeOperationActive ||
        state.stage == TextSteganographyWorkflowStage.importing) {
      return TextSteganographyFailureCode.nativeBusy;
    }
    if (carrierCount < state.profile.minimumCarriersForPayload(0)) {
      return TextSteganographyFailureCode.insufficientCarrierCount;
    }
    return null;
  }

  static TextSteganographyPublicState applySnapshot(
    TextSteganographyPublicState state,
    TextSteganographyJobSnapshot snapshot,
  ) {
    final stage = switch (snapshot.status) {
      TextSteganographyJobStatus.queued =>
        TextSteganographyWorkflowStage.queued,
      TextSteganographyJobStatus.cancelling =>
        TextSteganographyWorkflowStage.cancelling,
      _ => TextSteganographyWorkflowStage.running,
    };
    return state.copyWith(
      stage: stage,
      jobPhase: snapshot.phase,
      progress: snapshot.progress,
      requiredCarriers: snapshot.requiredCarriers == 0
          ? state.requiredCarriers
          : snapshot.requiredCarriers,
      eligibleCarriers: snapshot.eligibleCarriers,
    );
  }

  static TextSteganographyPublicState applyFailure(
    TextSteganographyPublicState state,
    TextSteganographyFailureResolution resolution,
  ) {
    if (resolution.disposition ==
        TextSteganographyFailureDisposition.cancelled) {
      return state.copyWith(
        stage: TextSteganographyWorkflowStage.cancelled,
        jobPhase: TextSteganographyJobPhase.complete,
        progress: null,
      );
    }
    return state.copyWith(
      stage:
          resolution.disposition == TextSteganographyFailureDisposition.timedOut
          ? TextSteganographyWorkflowStage.timedOut
          : TextSteganographyWorkflowStage.failed,
      jobPhase: null,
      progress: null,
      encodedOutputAvailable: false,
      decodedPayloadAvailable: false,
      failure: resolution.failure,
      nativeErrorCode: resolution.nativeCode,
    );
  }

  static TextSteganographyPublicState applyDirectFailure(
    TextSteganographyPublicState state,
    TextSteganographyFailureCode failure,
  ) {
    return state.copyWith(
      stage: TextSteganographyWorkflowStage.failed,
      jobPhase: null,
      progress: null,
      encodedOutputAvailable: false,
      decodedPayloadAvailable: false,
      failure: failure,
      nativeErrorCode: null,
    );
  }
}
