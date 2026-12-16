import 'dart:convert';
import 'dart:ffi';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../domain/send_origin.dart';
import 'secure_communication_native_send_origin.dart';

import 'package:ffi/ffi.dart';

import '../../../../services/crypto_native/crypto_native.dart';
import '../../../../services/crypto_native/crypto_native_bindings.dart'
    show cvtCryptoProtectedSecretDestroy;
import '../../application/durable_job_ports.dart';
import '../../application/durable_pairing_ports.dart';
import '../../application/identity_use_cases.dart';
import '../../domain/message_models.dart';
import '../../domain/secure_communication_limits.dart';
import 'secure_communication_native_bindings.dart';
import 'secure_communication_native_models.dart';
import 'secure_communication_native_protected_message.dart';

/// Durable jobs are an opt-in ABI candidate. The native capability snapshot
/// remains the source of truth; this constant only keeps the Dart layout
/// checks explicit and does not enable the feature.
const int secureCommunicationDurableJobAbiVersion = 1;

mixin SecureCommunicationNativeDurableJobMixin
    implements SecureCommunicationDurableJobGateway {
  SecureCommunicationNativeCapabilities get capabilitySnapshot;

  bool get mlsSessionSupported;

  bool get protectedMessageIoSupported;

  @override
  bool get durableJobsSupported {
    final snapshot = capabilitySnapshot;
    const required =
        SecureCommunicationNativeCapability.mlsSession |
        SecureCommunicationNativeCapability.durablePersistence |
        SecureCommunicationNativeCapability.rollbackProtection |
        SecureCommunicationNativeCapability.encryptedStorage |
        SecureCommunicationNativeCapability.deviceKeyBinding |
        SecureCommunicationNativeCapability.identityRecovery |
        SecureCommunicationNativeCapability.protectedSurface |
        SecureCommunicationNativeCapability.protectedMessageIo;
    bool abiMatches;
    try {
      abiMatches =
          cvtSecureCommunicationDurableJobAbiVersion() ==
          secureCommunicationDurableJobAbiVersion;
    } on Object {
      abiMatches = false;
    }
    return snapshot.has(required) &&
        abiMatches &&
        mlsSessionSupported &&
        protectedMessageIoSupported;
  }

  @override
  SecureCommunicationDurableJob start(
    SecureCommunicationDurableJobRequest request,
  ) {
    _requireDurableCapability(request.operation);
    final identity = request.localIdentity;
    if (identity is! NativeCommunicationIdentityHandle) {
      throw ArgumentError.value(identity, 'localIdentity');
    }
    final identityHandle = identity.nativeReference.handleForNativePlatformUse;
    if (!_isValidHandle(identityHandle)) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_identity_handle',
        code: 9,
      );
    }
    final admission = request.admission;
    final localPublication =
        request.operation ==
        SecureCommunicationDurableJobOperation.recipientKeyPackage;
    if (localPublication != (admission == null) ||
        (admission != null &&
            admission is! NativeSecureCommunicationDurablePairingHandle)) {
      throw ArgumentError.value(admission, 'admission');
    }
    final admissionHandle = admission == null
        ? 0
        : (admission as NativeSecureCommunicationDurablePairingHandle)
              .nativeReference
              .handleForNativePlatformUse;
    if (!localPublication && !_isValidHandle(admissionHandle)) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_admission_handle',
        code: 9,
      );
    }

    final path = _DurableBuffer.fromBytes(utf8.encode(request.databasePath));
    final generation = _DurableBuffer.fromBytes(request.conversationGeneration);
    final input = request.input == null
        ? null
        : _DurableBuffer.fromBytes(request.input!);
    final nativeRequest =
        calloc<CvtSecureCommunicationDurableJobStartRequestV1>();
    final nativeResult =
        calloc<CvtSecureCommunicationDurableJobStartResultV1>();
    var startedHandle = 0;
    try {
      _initializeHeader(
        nativeRequest.ref.header,
        sizeOf<CvtSecureCommunicationDurableJobStartRequestV1>(),
      );
      nativeRequest.ref
        ..operation = request.operation.nativeId
        ..role = request.role.nativeId
        ..localIdentityHandle = identityHandle
        ..admissionHandle = admissionHandle
        ..databasePath = path.pointer
        ..databasePathLength = path.length
        ..conversationGeneration = generation.pointer
        ..currentSlot = request.currentSlot
        ..updateSlot = request.updateSlot
        ..initialEpoch = request.initialEpoch
        ..input = input?.pointer ?? nullptr
        ..inputLength = input?.length ?? 0
        ..plaintextHandle = _plaintextHandle(request);
      final commandId = request.commandId;
      for (var index = 0; index < 16; index++) {
        nativeRequest.ref.commandId[index] = commandId[index];
      }
      _initializeHeader(
        nativeResult.ref.header,
        sizeOf<CvtSecureCommunicationDurableJobStartResultV1>(),
      );
      _check(
        cvtSecureCommunicationDurableJobStart(nativeRequest, nativeResult),
        'durable_job_start',
      );
      _validateHeader(
        nativeResult.ref.header,
        sizeOf<CvtSecureCommunicationDurableJobStartResultV1>(),
        'durable_job_start_result',
      );
      startedHandle = nativeResult.ref.jobHandle;
      if (!_isValidHandle(startedHandle)) {
        throw const SecureCommunicationNativeException(
          operation: 'durable_job_handle',
          code: 4,
        );
      }
      final job = _FfiDurableJob.adopt(startedHandle, request.operation);
      startedHandle = 0;
      return job;
    } finally {
      if (startedHandle != 0) {
        _destroyDurableJobHandle(startedHandle, throwOnError: false);
      }
      path.dispose();
      generation.dispose();
      input?.dispose();
      calloc.free(nativeRequest);
      calloc.free(nativeResult);
    }
  }

  void _requireDurableCapability(
    SecureCommunicationDurableJobOperation operation,
  ) {
    if (!durableJobsSupported) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_start',
        code: SecureCommunicationNativeException.unavailableCode,
      );
    }
    if ((operation == SecureCommunicationDurableJobOperation.applicationSend) ||
        operation ==
            SecureCommunicationDurableJobOperation.applicationReceive) {
      final snapshot = capabilitySnapshot;
      if (!snapshot.has(
            SecureCommunicationNativeCapability.protectedMessageIo,
          ) ||
          !protectedMessageIoSupported) {
        throw const SecureCommunicationNativeException(
          operation: 'durable_job_protected_message_io',
          code: SecureCommunicationNativeException.unavailableCode,
        );
      }
    }
  }

  static int _plaintextHandle(SecureCommunicationDurableJobRequest request) {
    final plaintext = request.plaintext;
    if (plaintext == null) {
      return 0;
    }
    if (plaintext is! NativeProtectedPlaintextSourceHandle) {
      throw ArgumentError.value(plaintext, 'plaintext');
    }
    final length = plaintext.byteLength;
    if (length <= 0 || length > SecureCommunicationLimits.maxApplicationBytes) {
      throw ArgumentError.value(length, 'plaintext.byteLength');
    }
    final handle = plaintext.nativeReference.handleForNativePlatformUse;
    if (!_isValidHandle(handle)) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_plaintext_handle',
        code: 9,
      );
    }
    return handle;
  }
}

final class _FfiDurableJob implements SecureCommunicationDurableJob {
  _FfiDurableJob._(this._handle, this._operation) {
    if (!_isValidHandle(_handle)) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_handle',
        code: 4,
      );
    }
    _finalizer.attach(this, _handle, detach: this);
  }

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    _destroyDurableJobHandle(handle, throwOnError: false);
  });

  final SecureCommunicationDurableJobOperation _operation;
  int _handle;
  bool _disposed = false;

  static _FfiDurableJob adopt(
    int handle,
    SecureCommunicationDurableJobOperation operation,
  ) => _FfiDurableJob._(handle, operation);

  @override
  SecureCommunicationDurableJobSnapshot poll() {
    _requireActive();
    final request = calloc<CvtSecureCommunicationDurableJobRequestV1>();
    final result = calloc<CvtSecureCommunicationDurableJobPollResultV1>();
    try {
      _initializeRequestHeader(request.ref, _handle);
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationDurableJobPollResultV1>(),
      );
      _check(
        cvtSecureCommunicationDurableJobPoll(request, result),
        'durable_job_poll',
      );
      _validateHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationDurableJobPollResultV1>(),
        'durable_job_poll_result',
      );
      final snapshot = _decodePoll(result.ref);
      return snapshot;
    } finally {
      calloc.free(request);
      calloc.free(result);
    }
  }

  @override
  SecureCommunicationDurableJobCancellation cancel() {
    _requireActive();
    final request = calloc<CvtSecureCommunicationDurableJobRequestV1>();
    final result = calloc<CvtSecureCommunicationDurableJobCancelResultV1>();
    try {
      _initializeRequestHeader(request.ref, _handle);
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationDurableJobCancelResultV1>(),
      );
      _check(
        cvtSecureCommunicationDurableJobCancel(request, result),
        'durable_job_cancel',
      );
      _validateHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationDurableJobCancelResultV1>(),
        'durable_job_cancel_result',
      );
      if (result.ref.reservedU32 != 0) {
        throw const SecureCommunicationNativeException(
          operation: 'durable_job_cancel_result',
          code: 4,
        );
      }
      return _fromCancellation(result.ref.disposition);
    } finally {
      calloc.free(request);
      calloc.free(result);
    }
  }

  @override
  SecureCommunicationDurableJobResult takeResult() {
    _requireActive();
    final snapshot = poll();
    if (snapshot.status != SecureCommunicationDurableJobStatus.succeeded) {
      _rejectNonSuccess(snapshot);
    }
    if (snapshot.resultBytes < 0 ||
        snapshot.resultBytes >
            SecureCommunicationLimits.maxBootstrapBundleBytes) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_result_capacity',
        code: 2,
      );
    }
    final capacity = snapshot.resultBytes;
    final sendOrigin = readNativeJobSendOrigin(_handle);
    final output = _DurableBuffer(capacity);
    final outputLength = calloc<IntPtr>();
    final request =
        calloc<CvtSecureCommunicationDurableJobTakeResultRequestV1>();
    final nativeResult = calloc<CvtSecureCommunicationDurableJobTakeResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationDurableJobTakeResultRequestV1>(),
      );
      request.ref
        ..jobHandle = _handle
        ..output = capacity == 0 ? nullptr : output.pointer
        ..outputCapacity = capacity
        ..outputLength = outputLength;
      _initializeHeader(
        nativeResult.ref.header,
        sizeOf<CvtSecureCommunicationDurableJobTakeResultV1>(),
      );
      _check(
        cvtSecureCommunicationDurableJobTakeResult(request, nativeResult),
        'durable_job_take_result',
      );
      _validateHeader(
        nativeResult.ref.header,
        sizeOf<CvtSecureCommunicationDurableJobTakeResultV1>(),
        'durable_job_take_result_header',
      );
      final length = outputLength.value;
      if (length < 0 || length != capacity || length > output.length) {
        throw const SecureCommunicationNativeException(
          operation: 'durable_job_take_result_length',
          code: 2,
        );
      }
      return _decodeResult(
        nativeResult.ref,
        output.bytes.sublist(0, length),
        sendOrigin,
      );
    } finally {
      if (nativeResult.ref.protectedMessageHandle != 0) {
        cvtCryptoProtectedSecretDestroy(
          nativeResult.ref.protectedMessageHandle,
        );
      }
      output.dispose();
      calloc.free(outputLength);
      calloc.free(request);
      calloc.free(nativeResult);
    }
  }

  @override
  void dispose() {
    if (_handle == 0) {
      return;
    }
    _disposed = true;
    _finalizer.detach(this);
    final handle = _handle;
    _handle = 0;
    try {
      _destroyDurableJobHandle(handle, throwOnError: true);
    } on Object {
      _handle = handle;
      _finalizer.attach(this, handle, detach: this);
      rethrow;
    }
  }

  void _requireActive() {
    if (_disposed || !_isValidHandle(_handle)) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_handle',
        code: 9,
      );
    }
  }

  SecureCommunicationDurableJobSnapshot _decodePoll(
    CvtSecureCommunicationDurableJobPollResultV1 native,
  ) {
    final operation = _fromOperation(native.operation);
    if (operation != _operation ||
        native.commitOutcome < 0 ||
        native.commitOutcome > 3 ||
        native.resultBytes < 0 ||
        native.resultBytes >
            SecureCommunicationLimits.maxBootstrapBundleBytes ||
        native.resultFlags & ~SecureCommunicationDurableJobResultFlag.known !=
            0) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_poll_facts',
        code: 4,
      );
    }
    final status = _fromStatus(native.status);
    final phase = _fromPhase(native.phase);
    final terminal = status.isTerminal;
    if ((terminal && phase != SecureCommunicationDurableJobPhase.complete) ||
        (!terminal && phase == SecureCommunicationDurableJobPhase.complete) ||
        (status == SecureCommunicationDurableJobStatus.failed &&
            native.errorCode == 0) ||
        (status != SecureCommunicationDurableJobStatus.failed &&
            native.errorCode != 0) ||
        (status != SecureCommunicationDurableJobStatus.succeeded &&
            (native.resultFlags != 0 || native.resultBytes != 0))) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_poll_facts',
        code: 4,
      );
    }
    return SecureCommunicationDurableJobSnapshot(
      operation: operation,
      status: status,
      phase: phase,
      errorCode: native.errorCode,
      resultFlags: native.resultFlags,
      resultBytes: native.resultBytes,
      commitOutcome: SecureCommunicationCommitOutcome.fromNative(
        native.commitOutcome,
      ),
    );
  }

  SecureCommunicationDurableJobResult _decodeResult(
    CvtSecureCommunicationDurableJobTakeResultV1 native,
    Uint8List output,
    SecureCommunicationSendOrigin? sendOrigin,
  ) {
    final operation = _fromOperation(native.operation);
    final flags = native.resultFlags;
    if (operation != _operation ||
        flags & ~SecureCommunicationDurableJobResultFlag.known != 0 ||
        !_isZero(native.reservedBytes, 6)) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_result_facts',
        code: 4,
      );
    }
    final hasWire = _hasFlag(
      flags,
      SecureCommunicationDurableJobResultFlag.hasWire,
    );
    final hasProtected = _hasFlag(
      flags,
      SecureCommunicationDurableJobResultFlag.hasProtectedMessage,
    );
    final hasHistory = _hasFlag(
      flags,
      SecureCommunicationDurableJobResultFlag.hasOutboxHistory,
    );
    if ((hasWire || hasHistory) != output.isNotEmpty ||
        (hasHistory !=
            (operation == SecureCommunicationDurableJobOperation.outboxList)) ||
        (hasHistory && (hasWire || hasProtected || output.length > 16384)) ||
        (hasWire && hasProtected) ||
        (!hasProtected &&
            (native.protectedMessageHandle != 0 ||
                native.protectedMessageLength != 0 ||
                native.protectedMessageProtection != 0))) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_result_payload',
        code: 4,
      );
    }
    if (_hasFlag(
          flags,
          SecureCommunicationDurableJobResultFlag.isRecoveryToken,
        ) &&
        output.length != 128) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_recovery_token',
        code: 2,
      );
    }
    if (!_hasFlag(flags, SecureCommunicationDurableJobResultFlag.hasReceipt) ||
        _isZero(native.receipt, 48)) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_receipt',
        code: 4,
      );
    }
    _validateResultMetadata(native, flags);
    validateNativeJobSendOrigin(sendOrigin, operation.nativeId, output);
    final protectedMessage = hasProtected
        ? _adoptProtectedResult(native)
        : null;
    return SecureCommunicationDurableJobResult(
      operation: operation,
      resultFlags: flags,
      output: output,
      receipt: _arrayBytes(native.receipt, 48),
      primaryObjectId: _arrayBytes(native.primaryObjectId, 32),
      secondaryObjectId: _arrayBytes(native.secondaryObjectId, 32),
      protocolDigest: _arrayBytes(native.protocolDigest, 32),
      keyPackageReference: _arrayBytes(native.keyPackageReference, 32),
      epoch: native.epoch,
      sessionPhase: native.sessionPhase,
      protectedMessage: protectedMessage,
      sendOrigin: sendOrigin,
    );
  }

  SecureCommunicationNativeProtectedMessage _adoptProtectedResult(
    CvtSecureCommunicationDurableJobTakeResultV1 native,
  ) {
    final protectedHandle = native.protectedMessageHandle;
    if (protectedHandle == 0 ||
        native.protectedMessageLength <= 0 ||
        native.protectedMessageLength >
            SecureCommunicationLimits.maxApplicationBytes) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_protected_message',
        code: 4,
      );
    }
    CryptoNativeCredentialHandle? credential;
    try {
      native.protectedMessageHandle = 0;
      credential = CryptoNative.adoptNativeCredentialHandle(protectedHandle);
      if (credential.utf8Length != native.protectedMessageLength ||
          credential.protection.code != native.protectedMessageProtection) {
        throw const SecureCommunicationNativeException(
          operation: 'durable_job_protected_message_facts',
          code: 4,
        );
      }
      final protectedMessage =
          SecureCommunicationNativeProtectedMessage.adoptOwnedCredential(
            credential,
          );
      credential = null;
      return protectedMessage;
    } finally {
      credential?.dispose();
    }
  }

  void _validateResultMetadata(
    CvtSecureCommunicationDurableJobTakeResultV1 native,
    int flags,
  ) {
    _validateConditionalArray(
      flags,
      SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId,
      native.primaryObjectId,
      32,
      'durable_job_primary_object',
    );
    _validateConditionalArray(
      flags,
      SecureCommunicationDurableJobResultFlag.hasSecondaryObjectId,
      native.secondaryObjectId,
      32,
      'durable_job_secondary_object',
    );
    _validateConditionalArray(
      flags,
      SecureCommunicationDurableJobResultFlag.hasProtocolDigest,
      native.protocolDigest,
      32,
      'durable_job_protocol_digest',
    );
    _validateConditionalArray(
      flags,
      SecureCommunicationDurableJobResultFlag.hasKeyPackageReference,
      native.keyPackageReference,
      32,
      'durable_job_key_package_reference',
    );
    if (_hasFlag(flags, SecureCommunicationDurableJobResultFlag.hasEpoch) &&
        !SecureCommunicationLimits.isValidUint64(native.epoch)) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_epoch',
        code: 4,
      );
    }
    if (!_hasFlag(flags, SecureCommunicationDurableJobResultFlag.hasEpoch) &&
        native.epoch != 0) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_epoch',
        code: 4,
      );
    }
    if (_hasFlag(
      flags,
      SecureCommunicationDurableJobResultFlag.hasSessionPhase,
    )) {
      if (native.sessionPhase < 1 || native.sessionPhase > 6) {
        throw const SecureCommunicationNativeException(
          operation: 'durable_job_session_phase',
          code: 4,
        );
      }
    } else if (native.sessionPhase != 0) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_job_session_phase',
        code: 4,
      );
    }
  }

  void _rejectNonSuccess(SecureCommunicationDurableJobSnapshot snapshot) {
    if (snapshot.status == SecureCommunicationDurableJobStatus.failed &&
        snapshot.errorCode != 0) {
      throw SecureCommunicationNativeException(
        operation: 'durable_job_take_result',
        code: snapshot.errorCode,
      );
    }
    throw const SecureCommunicationNativeException(
      operation: 'durable_job_take_result',
      code: 9,
    );
  }
}

void _initializeRequestHeader(
  CvtSecureCommunicationDurableJobRequestV1 request,
  int handle,
) {
  _initializeHeader(
    request.header,
    sizeOf<CvtSecureCommunicationDurableJobRequestV1>(),
  );
  request.jobHandle = handle;
}

void _initializeHeader(CvtSecureCommunicationAbiHeader header, int size) {
  header
    ..structSize = size
    ..abiVersion = secureCommunicationDurableJobAbiVersion
    ..reserved = 0;
}

void _validateHeader(
  CvtSecureCommunicationAbiHeader header,
  int expectedSize,
  String operation,
) {
  if (header.structSize != expectedSize ||
      header.abiVersion != secureCommunicationDurableJobAbiVersion ||
      header.reserved != 0) {
    throw SecureCommunicationNativeException(operation: operation, code: 4);
  }
}

void _check(int code, String operation) {
  if (code != 0) {
    throw SecureCommunicationNativeException(operation: operation, code: code);
  }
}

bool _isValidHandle(int value) =>
    value > 0 && SecureCommunicationLimits.isValidUint64(value);

SecureCommunicationDurableJobOperation _fromOperation(int value) {
  try {
    return SecureCommunicationDurableJobOperation.fromNative(value);
  } on ArgumentError {
    throw const SecureCommunicationNativeException(
      operation: 'durable_job_operation',
      code: 4,
    );
  }
}

SecureCommunicationDurableJobStatus _fromStatus(int value) {
  try {
    return SecureCommunicationDurableJobStatus.fromNative(value);
  } on ArgumentError {
    throw const SecureCommunicationNativeException(
      operation: 'durable_job_status',
      code: 4,
    );
  }
}

SecureCommunicationDurableJobPhase _fromPhase(int value) {
  try {
    return SecureCommunicationDurableJobPhase.fromNative(value);
  } on ArgumentError {
    throw const SecureCommunicationNativeException(
      operation: 'durable_job_phase',
      code: 4,
    );
  }
}

SecureCommunicationDurableJobCancellation _fromCancellation(int value) {
  try {
    return SecureCommunicationDurableJobCancellation.fromNative(value);
  } on ArgumentError {
    throw const SecureCommunicationNativeException(
      operation: 'durable_job_cancel_disposition',
      code: 4,
    );
  }
}

bool _hasFlag(int value, int flag) => (value & flag) == flag;

void _validateConditionalArray(
  int flags,
  int flag,
  Array<Uint8> value,
  int length,
  String operation,
) {
  final present = _hasFlag(flags, flag);
  if (present != !_isZero(value, length)) {
    throw SecureCommunicationNativeException(operation: operation, code: 4);
  }
}

bool _isZero(Array<Uint8> value, int length) {
  for (var index = 0; index < length; index += 1) {
    if (value[index] != 0) {
      return false;
    }
  }
  return true;
}

Uint8List _arrayBytes(Array<Uint8> value, int length) {
  final output = Uint8List(length);
  for (var index = 0; index < length; index += 1) {
    output[index] = value[index];
  }
  return output;
}

void _destroyDurableJobHandle(int handle, {required bool throwOnError}) {
  if (handle == 0) {
    return;
  }
  final request = calloc<CvtSecureCommunicationDurableJobRequestV1>();
  try {
    _initializeRequestHeader(request.ref, handle);
    final code = cvtSecureCommunicationDurableJobDestroy(request);
    if (throwOnError) {
      _check(code, 'durable_job_destroy');
    }
  } catch (_) {
    if (throwOnError) {
      rethrow;
    }
  } finally {
    calloc.free(request);
  }
}

final class _DurableBuffer {
  _DurableBuffer._(this.length, this.pointer);

  factory _DurableBuffer(int length) {
    if (length < 0) {
      throw ArgumentError.value(length, 'length');
    }
    return _DurableBuffer._(length, calloc<Uint8>(math.max(1, length)));
  }

  factory _DurableBuffer.fromBytes(List<int> bytes) {
    final buffer = _DurableBuffer(bytes.length);
    buffer.bytes.setAll(0, bytes);
    return buffer;
  }

  final int length;
  final Pointer<Uint8> pointer;
  bool _disposed = false;

  Uint8List get bytes {
    if (_disposed) {
      throw StateError('Durable job native buffer is disposed.');
    }
    return pointer.asTypedList(length);
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    try {
      cvtSecureCommunicationZero(pointer, length);
    } finally {
      calloc.free(pointer);
    }
  }
}
