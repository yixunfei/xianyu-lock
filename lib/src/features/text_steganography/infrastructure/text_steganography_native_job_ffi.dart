import 'dart:ffi';

import 'package:ffi/ffi.dart';

import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/crypto_native/crypto_native_bindings.dart';
import '../domain/text_steganography_models.dart';
import 'text_steganography_batch_codec.dart';
import 'text_steganography_native_bindings.dart';
import 'text_steganography_native_payload.dart';
import 'text_steganography_native_session.dart';
import 'text_steganography_native_support.dart';

TextSteganographyEncodeJob startFfiTextSteganographyEncodeJob({
  required int sessionHandle,
  required List<String> carriers,
  required TextSteganographyPayloadHandle payload,
  required TextSteganographyBucket? requestedBucket,
  required TextSteganographyBucket expectedBucket,
  required TextSteganographyProfileId profile,
}) {
  final wire = TextSteganographyBatchCodec.encode(carriers);
  final input = TextSteganographyNativePublicBuffer.fromBytes(wire);
  final outputHandle = calloc<Uint64>();
  try {
    checkTextSteganographyNative(
      cvtStegoTextEncodeJobStart(
        sessionHandle,
        requireNativeTextSteganographyPayload(payload)
            .handleForNativePlatformUse,
        requestedBucket?.nativeId ?? 0xffffffff,
        input.pointer,
        input.length,
        outputHandle,
      ),
      'text_steganography_encode_job_start',
    );
    final handle = outputHandle.value;
    outputHandle.value = 0;
    return _FfiTextSteganographyEncodeJob.adopt(
      handle,
      expectedBucket: expectedBucket,
      profile: profile,
      carrierCount: carriers.length,
    );
  } finally {
    if (outputHandle.value != 0) {
      cvtStegoTextJobDestroy(outputHandle.value);
    }
    calloc.free(outputHandle);
    input.dispose();
  }
}

TextSteganographyDecodeJob startFfiTextSteganographyDecodeJob({
  required int sessionHandle,
  required List<String> carriers,
  required TextSteganographyProfileId profile,
}) {
  final wire = TextSteganographyBatchCodec.encode(carriers);
  final input = TextSteganographyNativePublicBuffer.fromBytes(wire);
  final outputHandle = calloc<Uint64>();
  try {
    checkTextSteganographyNative(
      cvtStegoTextDecodeJobStart(
        sessionHandle,
        input.pointer,
        input.length,
        outputHandle,
      ),
      'text_steganography_decode_job_start',
    );
    final handle = outputHandle.value;
    outputHandle.value = 0;
    return _FfiTextSteganographyDecodeJob.adopt(
      handle,
      profile: profile,
      carrierCount: carriers.length,
    );
  } finally {
    if (outputHandle.value != 0) {
      cvtStegoTextJobDestroy(outputHandle.value);
    }
    calloc.free(outputHandle);
    input.dispose();
  }
}

abstract base class _FfiTextSteganographyJob implements TextSteganographyJob {
  _FfiTextSteganographyJob(this._handle, this.expectedOperation) {
    _finalizer.attach(this, _handle, detach: this);
  }

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    cvtStegoTextJobDestroy(handle);
  });

  int _handle;
  final TextSteganographyJobOperation expectedOperation;
  bool _disposed = false;

  @override
  TextSteganographyJobSnapshot poll() {
    _requireActive();
    final output = calloc<TextStegoJobPollNativeOutput>();
    try {
      checkTextSteganographyNative(
        cvtStegoTextJobPoll(_handle, output),
        'text_steganography_job_poll',
      );
      return _readSnapshot(output.ref);
    } finally {
      calloc.free(output);
    }
  }

  @override
  bool cancel() {
    _requireActive();
    final accepted = calloc<Uint8>();
    try {
      checkTextSteganographyNative(
        cvtStegoTextJobCancel(_handle, accepted),
        'text_steganography_job_cancel',
      );
      if (accepted.value > 1) {
        throw const TextSteganographyNativeException(
          operation: 'text_steganography_job_cancel_facts',
          code: 5,
        );
      }
      return accepted.value == 1;
    } finally {
      calloc.free(accepted);
    }
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _finalizer.detach(this);
    final handle = _handle;
    _handle = 0;
    final cancelOutput = calloc<Uint8>();
    try {
      cvtStegoTextJobCancel(handle, cancelOutput);
    } finally {
      calloc.free(cancelOutput);
    }
    checkTextSteganographyNative(
      cvtStegoTextJobDestroy(handle),
      'text_steganography_job_destroy',
    );
  }

  int get activeHandle {
    _requireActive();
    return _handle;
  }

  TextSteganographyJobSnapshot _readSnapshot(
    TextStegoJobPollNativeOutput native,
  ) {
    final operation = TextSteganographyJobOperation.fromNativeId(
      native.operation,
    );
    final status = TextSteganographyJobStatus.fromNativeId(native.status);
    final phase = TextSteganographyJobPhase.fromNativeId(native.phase);
    final bucket = native.bucket == 0xffffffff
        ? null
        : TextSteganographyBucket.fromNativeId(native.bucket);
    if (operation != expectedOperation ||
        native.completed < 0 ||
        native.total < 0 ||
        native.completed > native.total && native.total > 0 ||
        native.resultBytes < 0 ||
        native.requiredCarriers < 0 ||
        native.eligibleCarriers < 0 ||
        native.reserved[0] != 0 ||
        native.reserved[1] != 0 ||
        native.reserved[2] != 0 ||
        status == TextSteganographyJobStatus.failed && native.errorCode == 0 ||
        status != TextSteganographyJobStatus.failed && native.errorCode != 0) {
      throw const TextSteganographyNativeException(
        operation: 'text_steganography_job_poll_facts',
        code: 5,
      );
    }
    return TextSteganographyJobSnapshot(
      operation: operation,
      status: status,
      phase: phase,
      errorCode: native.errorCode,
      completed: native.completed,
      total: native.total,
      resultBytes: native.resultBytes,
      requiredCarriers: native.requiredCarriers,
      eligibleCarriers: native.eligibleCarriers,
      bucket: bucket,
      payloadProtectionCode: native.payloadProtection,
    );
  }

  void _requireActive() {
    if (_disposed) {
      throw StateError('Native text-steganography job is disposed.');
    }
  }
}

final class _FfiTextSteganographyEncodeJob extends _FfiTextSteganographyJob
    implements TextSteganographyEncodeJob {
  _FfiTextSteganographyEncodeJob._(
    int handle, {
    required this.expectedBucket,
    required this.profile,
    required this.carrierCount,
  }) : super(handle, TextSteganographyJobOperation.encode);

  factory _FfiTextSteganographyEncodeJob.adopt(
    int handle, {
    required TextSteganographyBucket expectedBucket,
    required TextSteganographyProfileId profile,
    required int carrierCount,
  }) {
    _validateJobHandle(handle);
    return _FfiTextSteganographyEncodeJob._(
      handle,
      expectedBucket: expectedBucket,
      profile: profile,
      carrierCount: carrierCount,
    );
  }

  final TextSteganographyBucket expectedBucket;
  final TextSteganographyProfileId profile;
  final int carrierCount;

  @override
  TextSteganographyEncodeResult consume() {
    final snapshot = poll();
    if (snapshot.status == TextSteganographyJobStatus.consumed) {
      throw const TextSteganographyNativeException(
        operation: 'text_steganography_encode_job_consumed',
        code: 9,
      );
    }
    _validateEncodeSnapshot(snapshot);
    final output = calloc<Uint8>(snapshot.resultBytes);
    final outputLength = calloc<IntPtr>();
    try {
      checkTextSteganographyNative(
        cvtStegoTextEncodeJobConsume(
          activeHandle,
          output,
          snapshot.resultBytes,
          outputLength,
        ),
        'text_steganography_encode_job_consume',
      );
      if (outputLength.value != snapshot.resultBytes) {
        throw const TextSteganographyNativeException(
          operation: 'text_steganography_encode_job_consume_length',
          code: 5,
        );
      }
      final carriers = TextSteganographyBatchCodec.decode(
        output.asTypedList(outputLength.value),
      );
      if (carriers.length != carrierCount) {
        throw const TextSteganographyNativeException(
          operation: 'text_steganography_encode_job_consume_facts',
          code: 5,
        );
      }
      return TextSteganographyEncodeResult(
        carriers: carriers,
        bucket: expectedBucket,
        requiredCarriers: snapshot.requiredCarriers,
        eligibleCarriers: snapshot.eligibleCarriers,
        profile: profile,
      );
    } finally {
      calloc.free(output);
      calloc.free(outputLength);
    }
  }

  void _validateEncodeSnapshot(TextSteganographyJobSnapshot snapshot) {
    if (snapshot.status != TextSteganographyJobStatus.succeeded ||
        snapshot.bucket != expectedBucket ||
        snapshot.requiredCarriers < 0 ||
        snapshot.requiredCarriers > carrierCount ||
        profile.transportFormat == TextSteganographyTransportFormat.cvf1 &&
            snapshot.requiredCarriers != expectedBucket.requiredCarriers ||
        snapshot.eligibleCarriers > carrierCount ||
        snapshot.resultBytes < 16 ||
        snapshot.resultBytes >
            TextSteganographyBatchCodec.maximumEncodedWireBound ||
        snapshot.payloadProtectionCode != 0) {
      throw const TextSteganographyNativeException(
        operation: 'text_steganography_encode_job_result_facts',
        code: 5,
      );
    }
  }
}

final class _FfiTextSteganographyDecodeJob extends _FfiTextSteganographyJob
    implements TextSteganographyDecodeJob {
  _FfiTextSteganographyDecodeJob._(
    int handle, {
    required this.profile,
    required this.carrierCount,
  }) : super(handle, TextSteganographyJobOperation.decode);

  factory _FfiTextSteganographyDecodeJob.adopt(
    int handle, {
    required TextSteganographyProfileId profile,
    required int carrierCount,
  }) {
    _validateJobHandle(handle);
    return _FfiTextSteganographyDecodeJob._(
      handle,
      profile: profile,
      carrierCount: carrierCount,
    );
  }

  final TextSteganographyProfileId profile;
  final int carrierCount;

  @override
  TextSteganographyDecodeResult consume() {
    final snapshot = poll();
    if (snapshot.status == TextSteganographyJobStatus.consumed) {
      throw const TextSteganographyNativeException(
        operation: 'text_steganography_decode_job_consumed',
        code: 9,
      );
    }
    _validateDecodeSnapshot(snapshot);
    final output = calloc<TextStegoDecodeNativeOutput>();
    CryptoNativeCredentialHandle? payload;
    try {
      checkTextSteganographyNative(
        cvtStegoTextDecodeJobConsume(activeHandle, output),
        'text_steganography_decode_job_consume',
      );
      final native = output.ref;
      final rawHandle = native.payloadHandle;
      output.ref.payloadHandle = 0;
      if (rawHandle == 0 ||
          native.bucket != snapshot.bucket!.nativeId ||
          native.requiredCarriers != snapshot.requiredCarriers ||
          native.payloadProtection != snapshot.payloadProtectionCode ||
          native.reserved[0] != 0 ||
          native.reserved[1] != 0 ||
          native.reserved[2] != 0) {
        if (rawHandle != 0) {
          cvtCryptoProtectedSecretDestroy(rawHandle);
        }
        throw const TextSteganographyNativeException(
          operation: 'text_steganography_decode_job_consume_facts',
          code: 5,
        );
      }
      payload = CryptoNative.adoptNativeCredentialHandle(rawHandle);
      if (payload.protection.code != native.payloadProtection) {
        throw const TextSteganographyNativeException(
          operation: 'text_steganography_decode_job_consume_protection',
          code: 5,
        );
      }
      final protectedPayload = NativeTextSteganographyPayloadHandle.adopt(
        payload,
      );
      final result = TextSteganographyDecodeResult(
        payload: protectedPayload,
        bucket: snapshot.bucket!,
        requiredCarriers: snapshot.requiredCarriers,
        profile: profile,
      );
      payload = null;
      return result;
    } catch (_) {
      payload?.dispose();
      rethrow;
    } finally {
      final unclaimed = output.ref.payloadHandle;
      if (unclaimed != 0) {
        cvtCryptoProtectedSecretDestroy(unclaimed);
      }
      calloc.free(output);
    }
  }

  void _validateDecodeSnapshot(TextSteganographyJobSnapshot snapshot) {
    final bucket = snapshot.bucket;
    if (snapshot.status != TextSteganographyJobStatus.succeeded ||
        bucket == null ||
        snapshot.requiredCarriers < 0 ||
        snapshot.requiredCarriers > carrierCount ||
        profile.transportFormat == TextSteganographyTransportFormat.cvf1 &&
            snapshot.requiredCarriers != bucket.requiredCarriers ||
        snapshot.resultBytes != 0 ||
        snapshot.eligibleCarriers != 0 ||
        snapshot.payloadProtectionCode <= 0) {
      throw const TextSteganographyNativeException(
        operation: 'text_steganography_decode_job_result_facts',
        code: 5,
      );
    }
  }
}

void _validateJobHandle(int handle) {
  if (handle == 0) {
    throw ArgumentError.value(handle, 'handle');
  }
}
