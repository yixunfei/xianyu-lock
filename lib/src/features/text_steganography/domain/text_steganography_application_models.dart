import 'text_steganography_models.dart';

enum TextSteganographyMode { encode, decode }

enum TextSteganographyWorkflowStage {
  idle,
  importing,
  ready,
  queued,
  running,
  cancelling,
  succeeded,
  failed,
  cancelled,
  timedOut;

  bool get isBusy => switch (this) {
    importing || queued || running || cancelling => true,
    _ => false,
  };
}

enum TextSteganographyFailureCode {
  nativeUnavailable,
  keyUnavailable,
  invalidFile,
  malformedUtf8,
  invalidLineEnding,
  emptyCarrier,
  carrierTooLarge,
  carrierLimit,
  fileChanged,
  invalidCarrierProfile,
  insufficientCarrierCount,
  probabilityCapacity,
  payloadTooLarge,
  authenticationFailed,
  nativeBusy,
  memoryProtection,
  operationTimedOut,
  internalFailure,
}

enum TextSteganographyCancellationReason {
  user,
  modeChanged,
  bucketChanged,
  profileChanged,
  importChanged,
  lifecycle,
  routeDisposed,
}

enum TextSteganographyCarrierImportErrorCode {
  invalidFile,
  malformedUtf8,
  invalidLineEnding,
  emptyCarrier,
  carrierTooLarge,
  carrierLimit,
  fileChanged,
  cancelled,
}

final class TextSteganographyCarrierImportException implements Exception {
  const TextSteganographyCarrierImportException(this.code, {this.line});

  final TextSteganographyCarrierImportErrorCode code;
  final int? line;

  @override
  String toString() => 'Text carrier import failed: ${code.name}.';
}

final class TextSteganographyCarrierImportRequest {
  const TextSteganographyCarrierImportRequest({
    required this.path,
    required this.displayName,
    required this.declaredBytes,
    this.poolBudget = TextSteganographyCarrierPoolBudget.defaultBudget,
  });

  final String path;
  final String displayName;
  final int declaredBytes;
  final TextSteganographyCarrierPoolBudget poolBudget;
}

final class TextSteganographyCarrierTextImportRequest {
  const TextSteganographyCarrierTextImportRequest({
    required this.text,
    required this.displayName,
    this.poolBudget = TextSteganographyCarrierPoolBudget.defaultBudget,
  });

  final String text;
  final String displayName;
  final TextSteganographyCarrierPoolBudget poolBudget;
}

final class TextSteganographyCarrierAdjustments {
  const TextSteganographyCarrierAdjustments({
    this.bomRemoved = false,
    this.blankLinesRemoved = 0,
    this.boundaryWhitespaceTrimmedLines = 0,
    this.nfcNormalizedLines = 0,
    this.normalizedLineEndings = 0,
  }) : assert(blankLinesRemoved >= 0),
       assert(boundaryWhitespaceTrimmedLines >= 0),
       assert(nfcNormalizedLines >= 0),
       assert(normalizedLineEndings >= 0);

  final bool bomRemoved;
  final int blankLinesRemoved;
  final int boundaryWhitespaceTrimmedLines;
  final int nfcNormalizedLines;
  final int normalizedLineEndings;

  bool get changed =>
      bomRemoved ||
      blankLinesRemoved > 0 ||
      boundaryWhitespaceTrimmedLines > 0 ||
      nfcNormalizedLines > 0 ||
      normalizedLineEndings > 0;
}

final class TextSteganographyCarrierBatch {
  TextSteganographyCarrierBatch({
    required List<String> carriers,
    required this.displayName,
    required this.sourceBytes,
    this.poolBudget = TextSteganographyCarrierPoolBudget.defaultBudget,
    this.oversizedCarrierCount = 0,
    this.adjustments = const TextSteganographyCarrierAdjustments(),
  }) : carriers = List<String>.unmodifiable(carriers) {
    if (this.carriers.isEmpty ||
        this.carriers.length > poolBudget.maximumEntries ||
        sourceBytes <= 0 ||
        sourceBytes > poolBudget.maximumSourceBytes ||
        oversizedCarrierCount < 0 ||
        oversizedCarrierCount > this.carriers.length) {
      throw ArgumentError('Imported text carrier facts are invalid.');
    }
  }

  final List<String> carriers;
  final String displayName;
  final int sourceBytes;
  final TextSteganographyCarrierPoolBudget poolBudget;
  final int oversizedCarrierCount;
  final TextSteganographyCarrierAdjustments adjustments;
}

final class TextSteganographyPublicState {
  const TextSteganographyPublicState({
    this.profile = TextSteganographyProfileId.technicalStatus,
    this.mode = TextSteganographyMode.encode,
    this.stage = TextSteganographyWorkflowStage.idle,
    this.bucket = TextSteganographyBucket.small,
    this.sourceName,
    this.sourceBytes = 0,
    this.carrierCount = 0,
    this.poolBudget = TextSteganographyCarrierPoolBudget.defaultBudget,
    this.admittedCarrierCount = 0,
    this.passthroughCarrierCount = 0,
    this.oversizedCarrierCount = 0,
    this.compatibleCarrierCount = 0,
    this.carrierAdjustments = const TextSteganographyCarrierAdjustments(),
    this.jobPhase,
    this.progress,
    this.requiredCarriers = 0,
    this.eligibleCarriers = 0,
    this.nativeOperationActive = false,
    this.encodedOutputAvailable = false,
    this.decodedPayloadAvailable = false,
    this.failure,
    this.nativeErrorCode,
  });

  final TextSteganographyProfileId profile;
  final TextSteganographyMode mode;
  final TextSteganographyWorkflowStage stage;
  final TextSteganographyBucket bucket;
  final String? sourceName;
  final int sourceBytes;
  final int carrierCount;
  final TextSteganographyCarrierPoolBudget poolBudget;
  final int admittedCarrierCount;
  final int passthroughCarrierCount;
  final int oversizedCarrierCount;
  final int compatibleCarrierCount;
  final TextSteganographyCarrierAdjustments carrierAdjustments;
  final TextSteganographyJobPhase? jobPhase;
  final double? progress;
  final int requiredCarriers;
  final int eligibleCarriers;
  final bool nativeOperationActive;
  final bool encodedOutputAvailable;
  final bool decodedPayloadAvailable;
  final TextSteganographyFailureCode? failure;
  final int? nativeErrorCode;

  bool get hasCarriers => carrierCount > 0;

  bool get isBusy => stage.isBusy || nativeOperationActive;

  TextSteganographyPublicState copyWith({
    TextSteganographyProfileId? profile,
    TextSteganographyMode? mode,
    TextSteganographyWorkflowStage? stage,
    TextSteganographyBucket? bucket,
    Object? sourceName = _unsetTextSteganographyStateValue,
    int? sourceBytes,
    int? carrierCount,
    TextSteganographyCarrierPoolBudget? poolBudget,
    int? admittedCarrierCount,
    int? passthroughCarrierCount,
    int? oversizedCarrierCount,
    int? compatibleCarrierCount,
    TextSteganographyCarrierAdjustments? carrierAdjustments,
    Object? jobPhase = _unsetTextSteganographyStateValue,
    Object? progress = _unsetTextSteganographyStateValue,
    int? requiredCarriers,
    int? eligibleCarriers,
    bool? nativeOperationActive,
    bool? encodedOutputAvailable,
    bool? decodedPayloadAvailable,
    Object? failure = _unsetTextSteganographyStateValue,
    Object? nativeErrorCode = _unsetTextSteganographyStateValue,
  }) {
    return TextSteganographyPublicState(
      profile: profile ?? this.profile,
      mode: mode ?? this.mode,
      stage: stage ?? this.stage,
      bucket: bucket ?? this.bucket,
      sourceName: identical(sourceName, _unsetTextSteganographyStateValue)
          ? this.sourceName
          : sourceName as String?,
      sourceBytes: sourceBytes ?? this.sourceBytes,
      carrierCount: carrierCount ?? this.carrierCount,
      poolBudget: poolBudget ?? this.poolBudget,
      admittedCarrierCount: admittedCarrierCount ?? this.admittedCarrierCount,
      passthroughCarrierCount:
          passthroughCarrierCount ?? this.passthroughCarrierCount,
      oversizedCarrierCount:
          oversizedCarrierCount ?? this.oversizedCarrierCount,
      compatibleCarrierCount:
          compatibleCarrierCount ?? this.compatibleCarrierCount,
      carrierAdjustments: carrierAdjustments ?? this.carrierAdjustments,
      jobPhase: identical(jobPhase, _unsetTextSteganographyStateValue)
          ? this.jobPhase
          : jobPhase as TextSteganographyJobPhase?,
      progress: identical(progress, _unsetTextSteganographyStateValue)
          ? this.progress
          : progress as double?,
      requiredCarriers: requiredCarriers ?? this.requiredCarriers,
      eligibleCarriers: eligibleCarriers ?? this.eligibleCarriers,
      nativeOperationActive:
          nativeOperationActive ?? this.nativeOperationActive,
      encodedOutputAvailable:
          encodedOutputAvailable ?? this.encodedOutputAvailable,
      decodedPayloadAvailable:
          decodedPayloadAvailable ?? this.decodedPayloadAvailable,
      failure: identical(failure, _unsetTextSteganographyStateValue)
          ? this.failure
          : failure as TextSteganographyFailureCode?,
      nativeErrorCode:
          identical(nativeErrorCode, _unsetTextSteganographyStateValue)
          ? this.nativeErrorCode
          : nativeErrorCode as int?,
    );
  }
}

const Object _unsetTextSteganographyStateValue = Object();
