import 'text_steganography_page_dependencies.dart';

enum TextSteganographyUiIssue {
  carrierPickerUnavailable,
  payloadInputUnavailable,
  revealUnavailable,
  saveFailed,
}

String textSteganographyBucketLabelKey(TextSteganographyBucket bucket) =>
    switch (bucket) {
      TextSteganographyBucket.small => 'toolbox.crypto.text_stego.bucket.small',
      TextSteganographyBucket.medium =>
        'toolbox.crypto.text_stego.bucket.medium',
      TextSteganographyBucket.large => 'toolbox.crypto.text_stego.bucket.large',
    };

String textSteganographyPhaseText(
  BuildContext context,
  TextSteganographyJobPhase? phase,
) {
  final key = switch (phase) {
    TextSteganographyJobPhase.queued =>
      'toolbox.crypto.text_stego.phase.queued',
    TextSteganographyJobPhase.parsing =>
      'toolbox.crypto.text_stego.phase.parsing',
    TextSteganographyJobPhase.admission =>
      'toolbox.crypto.text_stego.phase.admission',
    TextSteganographyJobPhase.binding =>
      'toolbox.crypto.text_stego.phase.binding',
    TextSteganographyJobPhase.fingerprint =>
      'toolbox.crypto.text_stego.phase.fingerprint',
    TextSteganographyJobPhase.rank => 'toolbox.crypto.text_stego.phase.rank',
    TextSteganographyJobPhase.tail => 'toolbox.crypto.text_stego.phase.tail',
    TextSteganographyJobPhase.committing =>
      'toolbox.crypto.text_stego.phase.committing',
    TextSteganographyJobPhase.complete =>
      'toolbox.crypto.text_stego.phase.complete',
    null => 'toolbox.crypto.text_stego.phase.queued',
  };
  return cryptoToolText(context, key);
}

String textSteganographyFailureText(
  BuildContext context,
  TextSteganographyFailureCode failure,
) {
  final key = switch (failure) {
    TextSteganographyFailureCode.nativeUnavailable =>
      'toolbox.crypto.text_stego.error.native_unavailable',
    TextSteganographyFailureCode.keyUnavailable =>
      'toolbox.crypto.text_stego.error.key_acquisition',
    TextSteganographyFailureCode.invalidFile ||
    TextSteganographyFailureCode.malformedUtf8 ||
    TextSteganographyFailureCode.invalidLineEnding ||
    TextSteganographyFailureCode.emptyCarrier =>
      'toolbox.crypto.text_stego.error.invalid_file',
    TextSteganographyFailureCode.carrierTooLarge ||
    TextSteganographyFailureCode.carrierLimit =>
      'toolbox.crypto.text_stego.error.carrier_limit',
    TextSteganographyFailureCode.fileChanged =>
      'toolbox.crypto.text_stego.error.file_changed',
    TextSteganographyFailureCode.invalidCarrierProfile =>
      'toolbox.crypto.text_stego.error.invalid_profile',
    TextSteganographyFailureCode.insufficientCarrierCount =>
      'toolbox.crypto.text_stego.error.insufficient_carriers',
    TextSteganographyFailureCode.probabilityCapacity =>
      'toolbox.crypto.text_stego.error.probability_capacity',
    TextSteganographyFailureCode.payloadTooLarge =>
      'toolbox.crypto.text_stego.error.payload_too_large',
    TextSteganographyFailureCode.authenticationFailed =>
      'toolbox.crypto.text_stego.error.authentication',
    TextSteganographyFailureCode.nativeBusy =>
      'toolbox.crypto.text_stego.error.native_busy',
    TextSteganographyFailureCode.memoryProtection =>
      'toolbox.crypto.text_stego.error.memory_protection',
    TextSteganographyFailureCode.operationTimedOut =>
      'toolbox.crypto.text_stego.error.timeout',
    TextSteganographyFailureCode.internalFailure =>
      'toolbox.crypto.text_stego.error.internal',
  };
  return cryptoToolText(context, key);
}

String textSteganographyUiIssueText(
  BuildContext context,
  TextSteganographyUiIssue issue,
) {
  final key = switch (issue) {
    TextSteganographyUiIssue.carrierPickerUnavailable =>
      'toolbox.crypto.text_stego.error.picker',
    TextSteganographyUiIssue.payloadInputUnavailable =>
      'toolbox.crypto.text_stego.error.payload_input',
    TextSteganographyUiIssue.revealUnavailable =>
      'toolbox.crypto.text_stego.error.reveal',
    TextSteganographyUiIssue.saveFailed =>
      'toolbox.crypto.text_stego.error.save',
  };
  return cryptoToolText(context, key);
}

String textSteganographyStateText(
  BuildContext context,
  TextSteganographyPublicState state,
) {
  final failure = state.failure;
  if (failure != null) {
    return textSteganographyFailureText(context, failure);
  }
  return switch (state.stage) {
    TextSteganographyWorkflowStage.idle => cryptoToolText(
      context,
      'toolbox.crypto.text_stego.status.idle',
    ),
    TextSteganographyWorkflowStage.importing => cryptoToolText(
      context,
      'toolbox.crypto.text_stego.status.importing',
    ),
    TextSteganographyWorkflowStage.ready => cryptoToolText(
      context,
      'toolbox.crypto.text_stego.status.ready',
    ),
    TextSteganographyWorkflowStage.queued ||
    TextSteganographyWorkflowStage.running => cryptoToolText(
      context,
      'toolbox.crypto.text_stego.status.running',
      params: <String, Object?>{
        'phase': textSteganographyPhaseText(context, state.jobPhase),
      },
    ),
    TextSteganographyWorkflowStage.cancelling => cryptoToolText(
      context,
      'toolbox.crypto.text_stego.status.cancelling',
    ),
    TextSteganographyWorkflowStage.succeeded => cryptoToolText(
      context,
      state.mode == TextSteganographyMode.encode
          ? 'toolbox.crypto.text_stego.status.encoded'
          : 'toolbox.crypto.text_stego.status.decoded',
    ),
    TextSteganographyWorkflowStage.failed => cryptoToolText(
      context,
      'toolbox.crypto.text_stego.error.internal',
    ),
    TextSteganographyWorkflowStage.cancelled => cryptoToolText(
      context,
      'toolbox.crypto.text_stego.status.cancelled',
    ),
    TextSteganographyWorkflowStage.timedOut => cryptoToolText(
      context,
      'toolbox.crypto.text_stego.error.timeout',
    ),
  };
}
