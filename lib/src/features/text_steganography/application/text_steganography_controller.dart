import '../../../core/crypto/strict_utf8_validation.dart';
import '../domain/text_steganography_application_models.dart';
import '../domain/text_steganography_models.dart';
import 'text_steganography_failure_mapper.dart';
import 'text_steganography_job_runner.dart';
import 'text_steganography_ports.dart';
import 'text_steganography_session.dart';
import 'text_steganography_session_owner.dart';
import 'text_steganography_workflow_policy.dart';

final class TextSteganographyController {
  TextSteganographyController({
    required TextSteganographyKeyProvider keyProvider,
    required TextSteganographySessionFactory sessionFactory,
    required TextSteganographyCarrierImporter carrierImporter,
    required TextSteganographyCarrierTextImporter carrierTextImporter,
    required this.admissionPlanner,
    TextSteganographyProfileId initialProfile =
        TextSteganographyProfileId.technicalStatus,
    TextSteganographyJobRunner? jobRunner,
  }) : _importers = _TextSteganographyImporters(
         carrierImporter,
         carrierTextImporter,
       ),
       _jobRunner = jobRunner ?? TextSteganographyJobRunner(),
       _state = TextSteganographyPublicState(
         profile: initialProfile,
         requiredCarriers: initialProfile.minimumCarriers(
           TextSteganographyBucket.small,
         ),
       ),
       _sessionOwner = TextSteganographySessionOwner(
         keyProvider,
         sessionFactory,
       );

  final _TextSteganographyImporters _importers;
  final TextSteganographyJobRunner _jobRunner;
  final TextSteganographySessionOwner _sessionOwner;
  final Set<void Function()> _listeners = <void Function()>{};
  final TextSteganographyCarrierAdmissionPlanner admissionPlanner;

  TextSteganographyPublicState _state;
  TextSteganographyBucket _encodingBucket = TextSteganographyBucket.small;
  List<String> _carriers = const <String>[];
  TextSteganographyCarrierAdmissionPlan? _admissionPlan;
  List<String>? _encodedCarriers;
  TextSteganographyPayloadHandle? _decodedPayload;
  TextSteganographyJob? _activeJob;
  TextSteganographyCancellationSignal? _importCancellation;
  bool _disposed = false;
  int _epoch = 0;

  TextSteganographyPublicState get state => _state;

  List<String>? get encodedCarriers => _encodedCarriers;

  TextSteganographyCarrierPoolBudget get poolBudget => _state.poolBudget;

  TextSteganographyPayloadHandle duplicateDecodedPayload() {
    _requireActive();
    final payload = _decodedPayload;
    if (payload == null) {
      throw StateError('No decoded text-steganography payload is available.');
    }
    return payload.duplicate();
  }

  void addListener(void Function() listener) {
    _requireActive();
    _listeners.add(listener);
  }

  void removeListener(void Function() listener) => _listeners.remove(listener);

  Future<void> importCarriers(TextSteganographyCarrierImportRequest request) =>
      _importCarriers(
        displayName: request.displayName,
        read: (cancellation) =>
            _importers.file.read(request, cancellation: cancellation),
      );

  Future<void> importCarrierText(
    TextSteganographyCarrierTextImportRequest request,
  ) => _importCarriers(
    displayName: request.displayName,
    read: (cancellation) =>
        _importers.text.read(request, cancellation: cancellation),
  );

  Future<void> _importCarriers({
    required String displayName,
    required Future<TextSteganographyCarrierBatch> Function(
      TextSteganographyCancellationSignal cancellation,
    )
    read,
  }) async {
    _requireActive();
    _invalidateCurrentWork(TextSteganographyCancellationReason.importChanged);
    final operationEpoch = _epoch;
    final profile = _state.profile;
    final cancellation = TextSteganographyCancellationSignal();
    _importCancellation = cancellation;
    _carriers = const <String>[];
    _admissionPlan = null;
    _clearResults();
    _replaceState(
      TextSteganographyWorkflowPolicy.beginImport(
        _state,
        displayName: displayName,
      ),
    );
    try {
      final batch = await read(cancellation);
      if (!_accepts(operationEpoch)) {
        return;
      }
      final plan = await admissionPlanner.plan(
        batch.carriers,
        profile: profile,
        oversizedCarrierCount: batch.oversizedCarrierCount,
        cancellation: cancellation,
      );
      if (!_accepts(operationEpoch)) {
        return;
      }
      _carriers = batch.carriers;
      _admissionPlan = plan;
      _replaceState(
        TextSteganographyWorkflowPolicy.completeImport(_state, batch, plan),
      );
    } on TextSteganographyCarrierImportException catch (error) {
      if (_accepts(operationEpoch) &&
          error.code != TextSteganographyCarrierImportErrorCode.cancelled) {
        _recordFailure(
          TextSteganographyFailureMapper.carrierImport(error.code),
        );
      }
    } on Object {
      if (_accepts(operationEpoch)) {
        _recordFailure(TextSteganographyFailureCode.internalFailure);
      }
    } finally {
      if (identical(_importCancellation, cancellation)) {
        _importCancellation = null;
      }
    }
  }

  Future<void> encode(TextSteganographyPayloadHandle payload) async {
    _requireActive();
    final bucket = _state.bucket;
    final admission = _admissionPlan;
    final validationFailure = TextSteganographyWorkflowPolicy.validateEncode(
      state: _state,
      payloadBytes: payload.utf8Length,
      carrierCount: admission?.admittedCount ?? 0,
      bucket: bucket,
    );
    if (validationFailure != null) {
      _recordFailure(validationFailure);
      return;
    }
    final operationEpoch = _beginNativeOperation(
      _state.profile.minimumCarriersForPayload(
        payload.utf8Length,
        bucket: bucket,
      ),
    );
    TextSteganographyPayloadHandle? payloadLease;
    TextSteganographyEncodeJob? job;
    try {
      payloadLease = payload.duplicate();
      final session = await _ensureSession(operationEpoch);
      _throwIfSuperseded(operationEpoch);
      job = session.startEncode(
        carriers: admission!.select(_carriers),
        payload: payloadLease,
        bucket: bucket,
      );
      payloadLease.dispose();
      payloadLease = null;
      _throwIfSuperseded(operationEpoch, job: job);
      _activeJob = job;
      final result = await _jobRunner.run<TextSteganographyEncodeResult>(
        job: job,
        consume: job.consume,
        onSnapshot: (snapshot) => _handleSnapshot(operationEpoch, snapshot),
      );
      job = null;
      if (!_accepts(operationEpoch)) {
        return;
      }
      final merged = admission.merge(_carriers, result.carriers);
      _checkOutputBudget(merged, _state.poolBudget);
      _carriers = merged;
      _encodedCarriers = merged;
      _replaceState(
        TextSteganographyWorkflowPolicy.completeEncode(_state, result),
      );
    } on Object catch (error) {
      _handleOperationError(operationEpoch, error, encode: true);
    } finally {
      payloadLease?.dispose();
      _finishNativeOperation(job);
    }
  }

  Future<void> decode() async {
    _requireActive();
    final admission = _admissionPlan;
    final validationFailure = TextSteganographyWorkflowPolicy.validateDecode(
      state: _state,
      carrierCount: admission?.admittedCount ?? 0,
    );
    if (validationFailure != null) {
      _recordFailure(validationFailure);
      return;
    }
    final operationEpoch = _beginNativeOperation(
      _state.profile.minimumCarriersForPayload(0),
    );
    TextSteganographyDecodeJob? job;
    TextSteganographyDecodeResult? result;
    try {
      final session = await _ensureSession(operationEpoch);
      _throwIfSuperseded(operationEpoch);
      job = session.startDecode(admission!.select(_carriers));
      _throwIfSuperseded(operationEpoch, job: job);
      _activeJob = job;
      result = await _jobRunner.run<TextSteganographyDecodeResult>(
        job: job,
        consume: job.consume,
        onSnapshot: (snapshot) => _handleSnapshot(operationEpoch, snapshot),
      );
      job = null;
      if (!_accepts(operationEpoch)) {
        result.payload.dispose();
        result = null;
        return;
      }
      _decodedPayload?.dispose();
      _decodedPayload = result.payload;
      _replaceState(
        TextSteganographyWorkflowPolicy.completeDecode(_state, result),
      );
      result = null;
    } on Object catch (error) {
      result?.payload.dispose();
      _handleOperationError(operationEpoch, error, encode: false);
    } finally {
      _finishNativeOperation(job);
    }
  }

  void setMode(TextSteganographyMode mode) {
    _changeConfiguration(
      mode: mode,
      reason: TextSteganographyCancellationReason.modeChanged,
    );
  }

  void setBucket(TextSteganographyBucket bucket) {
    _changeConfiguration(
      bucket: bucket,
      reason: TextSteganographyCancellationReason.bucketChanged,
    );
  }

  void setProfile(TextSteganographyProfileId profile) {
    _requireActive();
    if (_state.profile == profile) {
      return;
    }
    _invalidateCurrentWork(TextSteganographyCancellationReason.profileChanged);
    _carriers = const <String>[];
    _admissionPlan = null;
    _clearResults();
    _sessionOwner.requestClose();
    _sessionOwner.closeIfIdle(operationActive: _state.nativeOperationActive);
    _replaceState(
      TextSteganographyWorkflowPolicy.applyProfile(_state, profile),
    );
  }

  bool cancel() {
    _requireActive();
    final importCancellation = _importCancellation;
    if (importCancellation != null) {
      _epoch += 1;
      importCancellation.cancel();
      _importCancellation = null;
      _replaceState(
        _state.copyWith(
          stage: TextSteganographyWorkflowStage.cancelled,
          jobPhase: null,
          progress: null,
          failure: null,
          nativeErrorCode: null,
        ),
      );
      return true;
    }
    final job = _activeJob;
    if (job == null) {
      if (_state.stage == TextSteganographyWorkflowStage.queued) {
        _epoch += 1;
        _replaceState(
          _state.copyWith(stage: TextSteganographyWorkflowStage.cancelled),
        );
        return true;
      }
      return false;
    }
    final accepted = job.cancel();
    if (accepted) {
      _replaceState(
        _state.copyWith(stage: TextSteganographyWorkflowStage.cancelling),
      );
    }
    return accepted;
  }

  void handleLifecycleInactive() {
    if (_disposed) {
      return;
    }
    _invalidateCurrentWork(TextSteganographyCancellationReason.lifecycle);
    _clearResults();
    _sessionOwner.requestClose();
    _sessionOwner.closeIfIdle(operationActive: _state.nativeOperationActive);
    _replaceState(
      TextSteganographyWorkflowPolicy.applyLifecycleInactive(
        _state,
        hasCarriers: _carriers.isNotEmpty,
      ),
    );
  }

  void clearCarriers() {
    _requireActive();
    _invalidateCurrentWork(TextSteganographyCancellationReason.importChanged);
    _carriers = const <String>[];
    _admissionPlan = null;
    _clearResults();
    _replaceState(TextSteganographyWorkflowPolicy.clearCarrierPool(_state));
  }

  int _beginNativeOperation(int requiredCarriers) {
    _epoch += 1;
    _clearResults();
    _replaceState(
      TextSteganographyWorkflowPolicy.beginOperation(
        _state,
        requiredCarriers: requiredCarriers,
      ),
    );
    return _epoch;
  }

  void _changeConfiguration({
    TextSteganographyMode? mode,
    TextSteganographyBucket? bucket,
    required TextSteganographyCancellationReason reason,
  }) {
    _requireActive();
    final nextMode = mode ?? _state.mode;
    if (bucket != null) _encodingBucket = bucket;
    final nextBucket = nextMode == TextSteganographyMode.encode
        ? _encodingBucket
        : bucket ?? _state.bucket;
    if (nextMode == _state.mode && nextBucket == _state.bucket) {
      return;
    }
    _invalidateCurrentWork(reason);
    _clearResults();
    _replaceState(
      TextSteganographyWorkflowPolicy.applyConfiguration(
        _state,
        mode: nextMode,
        bucket: nextBucket,
        hasCarriers: _carriers.isNotEmpty,
      ),
    );
  }

  Future<TextSteganographySession> _ensureSession(int operationEpoch) async {
    return _sessionOwner.acquire(
      profile: _state.profile,
      verifyCurrent: () => _throwIfSuperseded(operationEpoch),
    );
  }

  void _handleSnapshot(
    int operationEpoch,
    TextSteganographyJobSnapshot snapshot,
  ) {
    if (!_accepts(operationEpoch)) {
      return;
    }
    _replaceState(
      TextSteganographyWorkflowPolicy.applySnapshot(_state, snapshot),
    );
  }

  void _handleOperationError(
    int operationEpoch,
    Object error, {
    required bool encode,
  }) {
    if (!_accepts(operationEpoch)) {
      return;
    }
    if (error is _TextSteganographySuperseded) {
      return;
    }
    final resolution = TextSteganographyFailureMapper.operation(
      error,
      encode: encode,
    );
    _replaceState(
      TextSteganographyWorkflowPolicy.applyFailure(_state, resolution),
    );
  }

  void _recordFailure(TextSteganographyFailureCode failure) => _replaceState(
    TextSteganographyWorkflowPolicy.applyDirectFailure(_state, failure),
  );

  void _invalidateCurrentWork(TextSteganographyCancellationReason reason) {
    _epoch += 1;
    _importCancellation?.cancel();
    _importCancellation = null;
    final job = _activeJob;
    if (job != null) {
      try {
        job.cancel();
      } on Object {
        // The runner remains responsible for terminal cleanup.
      }
    }
    if (reason == TextSteganographyCancellationReason.lifecycle ||
        reason == TextSteganographyCancellationReason.routeDisposed) {
      _sessionOwner.requestClose();
    }
  }

  void _finishNativeOperation(TextSteganographyJob? unownedJob) {
    _disposeUnownedTextSteganographyJob(unownedJob, activeJob: _activeJob);
    _activeJob = null;
    if (!_disposed && _state.nativeOperationActive) {
      _replaceState(_state.copyWith(nativeOperationActive: false));
    }
    _sessionOwner.closeIfRequested();
  }

  void _throwIfSuperseded(int operationEpoch, {TextSteganographyJob? job}) {
    if (_accepts(operationEpoch)) {
      return;
    }
    if (job != null) {
      try {
        job.cancel();
      } finally {
        job.dispose();
      }
    }
    throw const _TextSteganographySuperseded();
  }

  bool _accepts(int operationEpoch) => !_disposed && operationEpoch == _epoch;

  void _clearResults() {
    _encodedCarriers = null;
    _decodedPayload?.dispose();
    _decodedPayload = null;
  }

  void _replaceState(TextSteganographyPublicState value) {
    _state = value;
    if (!_disposed) {
      for (final listener in List<void Function()>.of(_listeners)) {
        listener();
      }
    }
  }

  void _requireActive() {
    if (_disposed) {
      throw StateError('Text-steganography controller is disposed.');
    }
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _invalidateCurrentWork(TextSteganographyCancellationReason.routeDisposed);
    _disposed = true;
    _clearResults();
    _carriers = const <String>[];
    _sessionOwner.closeIfIdle(operationActive: _state.nativeOperationActive);
    _listeners.clear();
  }
}

final class _TextSteganographyImporters {
  const _TextSteganographyImporters(this.file, this.text);

  final TextSteganographyCarrierImporter file;
  final TextSteganographyCarrierTextImporter text;
}

final class _TextSteganographySuperseded implements Exception {
  const _TextSteganographySuperseded();
}

void _disposeUnownedTextSteganographyJob(
  TextSteganographyJob? job, {
  required TextSteganographyJob? activeJob,
}) {
  if (job == null || identical(job, activeJob)) {
    return;
  }
  try {
    job.cancel();
  } on Object {
    // Best-effort cleanup continues with destroy.
  }
  try {
    job.dispose();
  } on Object {
    // Preserve the operation result already reflected in public state.
  }
}

void _checkOutputBudget(
  List<String> merged,
  TextSteganographyCarrierPoolBudget budget,
) {
  var remaining = budget.maximumOutputBytes - (merged.length - 1);
  for (final carrier in merged) {
    remaining -= StrictUtf8Validation.encodedLength(carrier);
    if (remaining < 0 || carrier.isEmpty) {
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.carrierLimit,
      );
    }
  }
}
