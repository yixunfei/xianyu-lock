import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/crypto_native/crypto_native_bindings.dart';
import '../domain/text_steganography_models.dart';
import 'text_steganography_batch_codec.dart';
import 'text_steganography_native_bindings.dart';
import 'text_steganography_native_job_ffi.dart';
import 'text_steganography_native_payload.dart';
import 'text_steganography_native_session.dart';
import 'text_steganography_native_support.dart';

abstract final class CryptoNativeTextSteganography {
  /// Only the fixed CVK1 public-key schema is released. Ordinary decoded
  /// secrets remain opaque and return null; stale handles still fail.
  static Uint8List? readPublicIdentityKeys(
    TextSteganographyPayloadHandle payload,
  ) {
    final output = calloc<Uint8>(64);
    try {
      final status = cvtStegoTextPublicIdentity(
        requireNativeTextSteganographyPayload(payload)
            .handleForNativePlatformUse,
        output,
        64,
      );
      if (status == 4) return null;
      checkTextSteganographyNative(
        status,
        'text_steganography_public_identity',
      );
      return Uint8List.fromList(output.asTypedList(64));
    } finally {
      output.asTypedList(64).fillRange(0, 64, 0);
      calloc.free(output);
    }
  }

  static Uint64List inspectCarriers(
    List<String> carriers,
    TextSteganographyProfileId profile,
  ) => inspectTextSteganographyCarriers(carriers, profile);

  static const int capability = 1 << 46;

  static bool get isSupported =>
      CryptoNative.isSupported &&
      CryptoNative.capabilities & capability == capability;

  static TextSteganographySession createSession(
    CryptoNativeKeyHandle key, {
    TextSteganographyProfileId profile =
        TextSteganographyProfileId.technicalStatus,
  }) {
    if (!isSupported) {
      throw UnsupportedError('Native text steganography is unavailable.');
    }
    if (key.length != 32) {
      throw ArgumentError.value(key.length, 'key.length');
    }
    final outputHandle = calloc<Uint64>();
    try {
      final status =
          profile.transportFormat == TextSteganographyTransportFormat.cvc1
          ? cvtStegoTextSessionCreateFormat(
              key.handleForNativePlatformUse,
              profile.nativeId,
              profile.transportFormat.nativeId,
              outputHandle,
            )
          : profile == TextSteganographyProfileId.technicalStatus
          ? cvtStegoTextSessionCreate(
              key.handleForNativePlatformUse,
              outputHandle,
            )
          : cvtStegoTextSessionCreateProfile(
              key.handleForNativePlatformUse,
              profile.nativeId,
              outputHandle,
            );
      checkTextSteganographyNative(status, 'text_steganography_session_create');
      final handle = outputHandle.value;
      outputHandle.value = 0;
      return _FfiTextSteganographySession.adopt(handle, profile);
    } finally {
      if (outputHandle.value != 0) {
        cvtStegoTextSessionDestroy(outputHandle.value);
      }
      calloc.free(outputHandle);
    }
  }
}

final class _FfiTextSteganographySession implements TextSteganographySession {
  _FfiTextSteganographySession._(this._handle, this.profile) {
    _finalizer.attach(this, _handle, detach: this);
  }

  factory _FfiTextSteganographySession.adopt(
    int handle,
    TextSteganographyProfileId profile,
  ) {
    if (handle == 0) {
      throw ArgumentError.value(handle, 'handle');
    }
    return _FfiTextSteganographySession._(handle, profile);
  }

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    cvtStegoTextSessionDestroy(handle);
  });

  static const int _autoBucket = 0xffffffff;
  int _handle;
  final TextSteganographyProfileId profile;
  bool _disposed = false;

  @override
  TextSteganographyEncodeResult encode({
    required List<String> carriers,
    required TextSteganographyPayloadHandle payload,
    TextSteganographyBucket? bucket,
  }) {
    _requireActive();
    final expectedBucket =
        bucket ?? profile.bucketForPayload(payload.utf8Length);
    if (payload.utf8Length > profile.maximumPayload(expectedBucket) ||
        carriers.length <
            profile.minimumCarriersForPayload(
              payload.utf8Length,
              bucket: expectedBucket,
            )) {
      throw ArgumentError('Payload or carrier batch does not fit the bucket.');
    }
    final wire = TextSteganographyBatchCodec.encode(carriers);
    final input = TextSteganographyNativePublicBuffer.fromBytes(wire);
    final bound = calloc<IntPtr>();
    try {
      checkTextSteganographyNative(
        cvtStegoTextEncodedBatchBound(input.pointer, input.length, bound),
        'text_steganography_encoded_bound',
      );
      validateTextSteganographyEncodedBound(wire.length, bound.value);
      return _encodeNative(
        input: input,
        outputCapacity: bound.value,
        payloadHandle: requireNativeTextSteganographyPayload(payload)
            .handleForNativePlatformUse,
        requestedBucket: bucket,
        expectedBucket: expectedBucket,
        carrierCount: carriers.length,
      );
    } finally {
      input.dispose();
      calloc.free(bound);
    }
  }

  TextSteganographyEncodeResult _encodeNative({
    required TextSteganographyNativePublicBuffer input,
    required int outputCapacity,
    required int payloadHandle,
    required TextSteganographyBucket? requestedBucket,
    required TextSteganographyBucket expectedBucket,
    required int carrierCount,
  }) {
    final output = calloc<Uint8>(outputCapacity);
    final outputLength = calloc<IntPtr>();
    final stats = calloc<TextStegoEncodeStatsNative>();
    try {
      checkTextSteganographyNative(
        cvtStegoTextEncode(
          _handle,
          payloadHandle,
          requestedBucket?.nativeId ?? _autoBucket,
          input.pointer,
          input.length,
          output,
          outputCapacity,
          outputLength,
          stats,
        ),
        'text_steganography_encode',
      );
      final length = outputLength.value;
      if (length < 16 || length > outputCapacity) {
        throw const TextSteganographyNativeException(
          operation: 'text_steganography_encode_length',
          code: 5,
        );
      }
      final carriers = TextSteganographyBatchCodec.decode(
        Uint8List.fromList(output.asTypedList(length)),
      );
      final native = stats.ref;
      final bucket = TextSteganographyBucket.fromNativeId(native.bucket);
      if (native.reserved != 0 ||
          bucket != expectedBucket ||
          carriers.length != carrierCount) {
        throw const TextSteganographyNativeException(
          operation: 'text_steganography_encode_facts',
          code: 5,
        );
      }
      return TextSteganographyEncodeResult(
        carriers: carriers,
        bucket: bucket,
        requiredCarriers: native.requiredCarriers,
        eligibleCarriers: native.eligibleCarriers,
        profile: profile,
      );
    } finally {
      calloc.free(output);
      calloc.free(outputLength);
      calloc.free(stats);
    }
  }

  @override
  TextSteganographyDecodeResult decode(List<String> carriers) {
    _requireActive();
    final wire = TextSteganographyBatchCodec.encode(carriers);
    final input = TextSteganographyNativePublicBuffer.fromBytes(wire);
    final output = calloc<TextStegoDecodeNativeOutput>();
    CryptoNativeCredentialHandle? payload;
    try {
      checkTextSteganographyNative(
        cvtStegoTextDecode(_handle, input.pointer, input.length, output),
        'text_steganography_decode',
      );
      final native = output.ref;
      final rawHandle = native.payloadHandle;
      output.ref.payloadHandle = 0;
      final bucket = TextSteganographyBucket.fromNativeId(native.bucket);
      if (rawHandle == 0 ||
          native.requiredCarriers < 0 ||
          native.requiredCarriers > carriers.length ||
          profile.transportFormat == TextSteganographyTransportFormat.cvf1 &&
              native.requiredCarriers != bucket.requiredCarriers ||
          native.reserved[0] != 0 ||
          native.reserved[1] != 0 ||
          native.reserved[2] != 0) {
        if (rawHandle != 0) {
          cvtCryptoProtectedSecretDestroy(rawHandle);
        }
        throw const TextSteganographyNativeException(
          operation: 'text_steganography_decode_facts',
          code: 5,
        );
      }
      payload = CryptoNative.adoptNativeCredentialHandle(rawHandle);
      if (payload.protection.code != native.payloadProtection) {
        throw const TextSteganographyNativeException(
          operation: 'text_steganography_decode_protection',
          code: 5,
        );
      }
      final protectedPayload = NativeTextSteganographyPayloadHandle.adopt(
        payload,
      );
      final result = TextSteganographyDecodeResult(
        payload: protectedPayload,
        bucket: bucket,
        requiredCarriers: native.requiredCarriers,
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
      input.dispose();
      calloc.free(output);
    }
  }

  @override
  TextSteganographyEncodeJob startEncode({
    required List<String> carriers,
    required TextSteganographyPayloadHandle payload,
    TextSteganographyBucket? bucket,
  }) {
    _requireActive();
    final expectedBucket =
        bucket ?? profile.bucketForPayload(payload.utf8Length);
    if (payload.utf8Length > profile.maximumPayload(expectedBucket) ||
        carriers.length <
            profile.minimumCarriersForPayload(
              payload.utf8Length,
              bucket: expectedBucket,
            )) {
      throw ArgumentError('Payload or carrier batch does not fit the bucket.');
    }
    return startFfiTextSteganographyEncodeJob(
      sessionHandle: _handle,
      carriers: carriers,
      payload: payload,
      requestedBucket: bucket,
      expectedBucket: expectedBucket,
      profile: profile,
    );
  }

  @override
  TextSteganographyDecodeJob startDecode(List<String> carriers) {
    _requireActive();
    return startFfiTextSteganographyDecodeJob(
      sessionHandle: _handle,
      carriers: carriers,
      profile: profile,
    );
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
    checkTextSteganographyNative(
      cvtStegoTextSessionDestroy(handle),
      'text_steganography_session_destroy',
    );
  }

  void _requireActive() {
    if (_disposed) {
      throw StateError('Native text-steganography session is disposed.');
    }
  }
}
