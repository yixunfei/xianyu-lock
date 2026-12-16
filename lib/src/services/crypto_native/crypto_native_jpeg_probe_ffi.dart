import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../core/security/sensitive_bytes.dart';
import 'crypto_native.dart';
import 'crypto_native_jpeg_bindings.dart';
import 'crypto_native_jpeg_models.dart';

export 'crypto_native_jpeg_models.dart';

abstract final class CryptoNativeJpegProbe {
  static const int probeCapability = 1 << 36;
  static const int codecCapability = 1 << 37;
  static const int maximumInputBytes = 128 * 1024 * 1024;
  static const int locatorDescriptorBytes = 23;
  static const int minimumPayloadBlockBytes = 26;
  static const int _bufferTooSmall = 8;

  static bool get isSupported =>
      CryptoNative.isSupported &&
      CryptoNative.capabilities & probeCapability == probeCapability;

  static bool get isCodecSupported =>
      isSupported &&
      CryptoNative.capabilities & codecCapability == codecCapability;

  static CryptoNativeJpegProbeFacts probe(Uint8List input) {
    _validateInput(input);
    if (!isSupported) {
      throw UnsupportedError('Native JPEG probe is unavailable.');
    }
    return _withNativeInput(input, (pointer) {
      final output = calloc<CryptoNativeJpegProbeOutput>();
      try {
        _check(cvtStegoJpegProbe(pointer, input.length, output), 'jpeg_probe');
        final value = output.ref;
        return CryptoNativeJpegProbeFacts(
          width: value.width,
          height: value.height,
          componentCount: value.componentCount,
          process: CryptoNativeJpegProcess.fromNativeId(value.processId),
          subsampling: CryptoNativeJpegSubsampling.fromNativeId(
            value.subsamplingId,
          ),
          markerCount: value.markerCount,
          scanCount: value.scanCount,
          quantizationTableCount: value.quantizationTableCount,
          metadataMarkerCount: value.metadataMarkerCount,
          hasJfif: value.hasJfif == 1,
          estimatedBlockCount: value.estimatedBlockCount,
          estimatedCoefficientBytes: value.estimatedCoefficientBytes,
        );
      } finally {
        calloc.free(output);
      }
    });
  }

  static CryptoNativeJpegCapacityFacts scanCoefficientCapacity(
    Uint8List input,
  ) {
    _validateInput(input);
    if (!isSupported) {
      throw UnsupportedError('Native JPEG capacity scan is unavailable.');
    }
    return _withNativeInput(input, (pointer) {
      final output = calloc<CryptoNativeJpegCapacityOutput>();
      try {
        _check(
          cvtStegoJpegCoefficientCapacityScan(pointer, input.length, output),
          'jpeg_coefficient_capacity_scan',
        );
        final value = output.ref;
        return CryptoNativeJpegCapacityFacts(
          totalBlockCount: value.totalBlockCount,
          lumaBlockCount: value.lumaBlockCount,
          nonzeroAcCount: value.nonzeroAcCount,
          lumaNonzeroAcCount: value.lumaNonzeroAcCount,
          lumaShrinkageSafeAcCount: value.lumaShrinkageSafeAcCount,
        );
      } finally {
        calloc.free(output);
      }
    });
  }

  static CryptoNativeJpegCandidateSession createCandidateSession({
    required Uint8List input,
    required CryptoNativeKeyHandle key,
  }) {
    _validateInput(input);
    if (!isSupported) {
      throw UnsupportedError('Native JPEG candidate selection is unavailable.');
    }
    return _withNativeInput(input, (pointer) {
      final outputHandle = calloc<Uint64>();
      final outputFacts = calloc<CryptoNativeJpegCandidateFactsOutput>();
      final outputProtection = calloc<Uint8>();
      try {
        _check(
          cvtStegoJpegCandidateSessionCreate(
            pointer,
            input.length,
            key.handleForNativePlatformUse,
            outputHandle,
            outputFacts,
            outputProtection,
          ),
          'jpeg_candidate_session_create',
        );
        final nativeFacts = outputFacts.ref;
        final facts = CryptoNativeJpegCandidateFacts(
          rawPairStableCount: nativeFacts.rawPairStableCount,
          texturedCandidateCount: nativeFacts.texturedCandidateCount,
          texturedBlockCount: nativeFacts.texturedBlockCount,
          textureThresholdBucket: nativeFacts.textureThresholdBucket,
          maximumOccupancyBasisPoints: nativeFacts.maximumOccupancyBasisPoints,
          orderedCandidateLimit: nativeFacts.orderedCandidateLimit,
        );
        return _FfiCryptoNativeJpegCandidateSession.adopt(
          outputHandle.value,
          facts: facts,
          protection: CryptoNativeMemoryProtection.fromCode(
            outputProtection.value,
          ),
        );
      } catch (_) {
        final handle = outputHandle.value;
        if (handle != 0) {
          cvtStegoJpegCandidateSessionDestroy(handle);
        }
        rethrow;
      } finally {
        calloc.free(outputHandle);
        calloc.free(outputFacts);
        calloc.free(outputProtection);
      }
    });
  }

  static CryptoNativeJpegProtocolFacts scanProtocolCapacity(Uint8List input) {
    _validateInput(input);
    _requireCodecSupport();
    return _withNativeInput(input, (pointer) {
      final output = calloc<CryptoNativeJpegProtocolFactsOutput>();
      try {
        _check(
          cvtStegoJpegProtocolCapacityScan(pointer, input.length, output),
          'jpeg_protocol_capacity_scan',
        );
        final value = output.ref;
        return CryptoNativeJpegProtocolFacts(
          texturedCandidateCount: value.texturedCandidateCount,
          orderedCandidateLimit: value.orderedCandidateLimit,
          locatorSupported: value.locatorSupported == 1,
          locatorPositionCount: value.locatorPositionCount,
          payloadCandidateLimit: value.payloadCandidateLimit,
          payloadCapacityBits: value.payloadCapacityBits,
          payloadCapacityBytes: value.payloadCapacityBytes,
        );
      } finally {
        calloc.free(output);
      }
    });
  }

  static CryptoNativeJpegEmbedResult embedSingle({
    required Uint8List input,
    required CryptoNativeKeyHandle key,
    required Uint8List locatorDescriptor,
    required Uint8List payloadBlock,
    int maximumOutputBytes = maximumInputBytes,
  }) {
    _validateInput(input);
    _validateCodecBuffers(
      locatorDescriptor: locatorDescriptor,
      payloadBlock: payloadBlock,
      maximumOutputBytes: maximumOutputBytes,
    );
    _requireCodecSupport();
    return _withNativeInput(input, (inputPointer) {
      return _withNativeInput(locatorDescriptor, (locatorPointer) {
        return _withNativeInput(payloadBlock, (payloadPointer) {
          return _embedSingleNative(
            inputPointer: inputPointer,
            inputLength: input.length,
            keyHandle: key.handleForNativePlatformUse,
            locatorPointer: locatorPointer,
            payloadPointer: payloadPointer,
            payloadLength: payloadBlock.length,
            maximumOutputBytes: maximumOutputBytes,
          );
        });
      });
    });
  }

  static Uint8List extractLocator(Uint8List input) {
    _validateInput(input);
    _requireCodecSupport();
    return _withNativeInput(input, (inputPointer) {
      final output = calloc<Uint8>(locatorDescriptorBytes);
      final outputLength = calloc<IntPtr>();
      try {
        _check(
          cvtStegoJpegLocatorExtract(
            inputPointer,
            input.length,
            output,
            locatorDescriptorBytes,
            outputLength,
          ),
          'jpeg_locator_extract',
        );
        if (outputLength.value != locatorDescriptorBytes) {
          throw const CryptoNativeException(
            operation: 'jpeg_locator_extract_length',
            code: 2,
          );
        }
        return Uint8List.fromList(output.asTypedList(locatorDescriptorBytes));
      } finally {
        output
            .asTypedList(locatorDescriptorBytes)
            .fillRange(0, locatorDescriptorBytes, 0);
        calloc.free(output);
        calloc.free(outputLength);
      }
    });
  }

  static CryptoNativeJpegPayloadResult extractPayloadBlock({
    required Uint8List input,
    required CryptoNativeKeyHandle key,
    int maximumOutputBytes = maximumInputBytes,
  }) {
    _validateInput(input);
    _validateMaximumOutputBytes(maximumOutputBytes);
    _requireCodecSupport();
    return _withNativeInput(input, (inputPointer) {
      final outputLength = calloc<IntPtr>();
      final outputProtection = calloc<Uint8>();
      try {
        final queryCode = cvtStegoJpegPayloadExtract(
          inputPointer,
          input.length,
          key.handleForNativePlatformUse,
          maximumOutputBytes,
          nullptr,
          0,
          outputLength,
          outputProtection,
        );
        if (queryCode != _bufferTooSmall) {
          _check(queryCode, 'jpeg_payload_extract_size');
        }
        final required = outputLength.value;
        if (required < minimumPayloadBlockBytes ||
            required > maximumOutputBytes) {
          throw const CryptoNativeException(
            operation: 'jpeg_payload_extract_length',
            code: 2,
          );
        }
        return _extractPayloadNative(
          inputPointer: inputPointer,
          inputLength: input.length,
          keyHandle: key.handleForNativePlatformUse,
          maximumOutputBytes: maximumOutputBytes,
          required: required,
          outputLength: outputLength,
          outputProtection: outputProtection,
        );
      } finally {
        calloc.free(outputLength);
        calloc.free(outputProtection);
      }
    });
  }

  static CryptoNativeJpegEmbedResult _embedSingleNative({
    required Pointer<Uint8> inputPointer,
    required int inputLength,
    required int keyHandle,
    required Pointer<Uint8> locatorPointer,
    required Pointer<Uint8> payloadPointer,
    required int payloadLength,
    required int maximumOutputBytes,
  }) {
    final outputLength = calloc<IntPtr>();
    final outputStats = calloc<CryptoNativeJpegEmbedStatsOutput>();
    try {
      final queryCode = cvtStegoJpegEmbed(
        inputPointer,
        inputLength,
        keyHandle,
        locatorPointer,
        locatorDescriptorBytes,
        payloadPointer,
        payloadLength,
        maximumOutputBytes,
        nullptr,
        0,
        outputLength,
        outputStats,
      );
      if (queryCode != _bufferTooSmall) {
        _check(queryCode, 'jpeg_embed_size');
      }
      final required = outputLength.value;
      if (required <= 0 || required > maximumOutputBytes) {
        throw const CryptoNativeException(
          operation: 'jpeg_embed_output_length',
          code: 2,
        );
      }
      return _writeEmbeddedOutput(
        inputPointer: inputPointer,
        inputLength: inputLength,
        keyHandle: keyHandle,
        locatorPointer: locatorPointer,
        payloadPointer: payloadPointer,
        payloadLength: payloadLength,
        maximumOutputBytes: maximumOutputBytes,
        required: required,
        outputLength: outputLength,
        outputStats: outputStats,
      );
    } finally {
      calloc.free(outputLength);
      calloc.free(outputStats);
    }
  }

  static CryptoNativeJpegEmbedResult _writeEmbeddedOutput({
    required Pointer<Uint8> inputPointer,
    required int inputLength,
    required int keyHandle,
    required Pointer<Uint8> locatorPointer,
    required Pointer<Uint8> payloadPointer,
    required int payloadLength,
    required int maximumOutputBytes,
    required int required,
    required Pointer<IntPtr> outputLength,
    required Pointer<CryptoNativeJpegEmbedStatsOutput> outputStats,
  }) {
    final output = calloc<Uint8>(required);
    try {
      _check(
        cvtStegoJpegEmbed(
          inputPointer,
          inputLength,
          keyHandle,
          locatorPointer,
          locatorDescriptorBytes,
          payloadPointer,
          payloadLength,
          maximumOutputBytes,
          output,
          required,
          outputLength,
          outputStats,
        ),
        'jpeg_embed',
      );
      final stats = outputStats.ref;
      if (outputLength.value != required || stats.outputBytes != required) {
        throw const CryptoNativeException(
          operation: 'jpeg_embed_output_length',
          code: 2,
        );
      }
      return CryptoNativeJpegEmbedResult(
        bytes: Uint8List.fromList(output.asTypedList(required)),
        locatorBits: stats.locatorBits,
        payloadBits: stats.payloadBits,
        locatorModifiedCoefficients: stats.locatorModifiedCoefficients,
        payloadModifiedCoefficients: stats.payloadModifiedCoefficients,
        protection: CryptoNativeMemoryProtection.fromCode(
          stats.secureMemoryProtection,
        ),
      );
    } finally {
      wipeSensitiveBytes(output.asTypedList(required));
      calloc.free(output);
    }
  }

  static CryptoNativeJpegPayloadResult _extractPayloadNative({
    required Pointer<Uint8> inputPointer,
    required int inputLength,
    required int keyHandle,
    required int maximumOutputBytes,
    required int required,
    required Pointer<IntPtr> outputLength,
    required Pointer<Uint8> outputProtection,
  }) {
    final output = calloc<Uint8>(required);
    try {
      _check(
        cvtStegoJpegPayloadExtract(
          inputPointer,
          inputLength,
          keyHandle,
          maximumOutputBytes,
          output,
          required,
          outputLength,
          outputProtection,
        ),
        'jpeg_payload_extract',
      );
      if (outputLength.value != required) {
        throw const CryptoNativeException(
          operation: 'jpeg_payload_extract_length',
          code: 2,
        );
      }
      return CryptoNativeJpegPayloadResult(
        bytes: Uint8List.fromList(output.asTypedList(required)),
        protection: CryptoNativeMemoryProtection.fromCode(
          outputProtection.value,
        ),
      );
    } finally {
      output.asTypedList(required).fillRange(0, required, 0);
      calloc.free(output);
    }
  }

  static T _withNativeInput<T>(
    Uint8List input,
    T Function(Pointer<Uint8> pointer) operation,
  ) {
    final pointer = calloc<Uint8>(input.length);
    try {
      pointer.asTypedList(input.length).setAll(0, input);
      return operation(pointer);
    } finally {
      wipeSensitiveBytes(pointer.asTypedList(input.length));
      calloc.free(pointer);
    }
  }

  static void _validateInput(Uint8List input) {
    if (input.isEmpty || input.length > maximumInputBytes) {
      throw RangeError.range(
        input.length,
        1,
        maximumInputBytes,
        'input.length',
      );
    }
  }

  static void _validateCodecBuffers({
    required Uint8List locatorDescriptor,
    required Uint8List payloadBlock,
    required int maximumOutputBytes,
  }) {
    if (locatorDescriptor.length != locatorDescriptorBytes) {
      throw RangeError.range(
        locatorDescriptor.length,
        locatorDescriptorBytes,
        locatorDescriptorBytes,
        'locatorDescriptor.length',
      );
    }
    if (payloadBlock.length < minimumPayloadBlockBytes ||
        payloadBlock.length > maximumInputBytes) {
      throw RangeError.range(
        payloadBlock.length,
        minimumPayloadBlockBytes,
        maximumInputBytes,
        'payloadBlock.length',
      );
    }
    _validateMaximumOutputBytes(maximumOutputBytes);
  }

  static void _validateMaximumOutputBytes(int maximumOutputBytes) {
    if (maximumOutputBytes <= 0 || maximumOutputBytes > maximumInputBytes) {
      throw RangeError.range(
        maximumOutputBytes,
        1,
        maximumInputBytes,
        'maximumOutputBytes',
      );
    }
  }

  static void _requireCodecSupport() {
    if (!isCodecSupported) {
      throw UnsupportedError('Native JPEG coefficient codec is unavailable.');
    }
  }

  static void _check(int code, String operation) {
    if (code != 0) {
      throw CryptoNativeException(operation: operation, code: code);
    }
  }
}

final class _FfiCryptoNativeJpegCandidateSession
    implements CryptoNativeJpegCandidateSession {
  _FfiCryptoNativeJpegCandidateSession._(
    this._handle, {
    required this.facts,
    required this.protection,
  }) : length = facts.orderedCandidateLimit {
    _finalizer.attach(this, _handle, detach: this);
  }

  factory _FfiCryptoNativeJpegCandidateSession.adopt(
    int handle, {
    required CryptoNativeJpegCandidateFacts facts,
    required CryptoNativeMemoryProtection protection,
  }) {
    if (handle == 0) {
      throw ArgumentError.value(handle, 'handle');
    }
    return _FfiCryptoNativeJpegCandidateSession._(
      handle,
      facts: facts,
      protection: protection,
    );
  }

  static final Finalizer<int> _finalizer = Finalizer<int>(
    cvtStegoJpegCandidateSessionDestroy,
  );

  int _handle;
  bool _disposed = false;

  @override
  final int length;

  @override
  final CryptoNativeJpegCandidateFacts facts;

  @override
  final CryptoNativeMemoryProtection protection;

  @override
  Uint32List readBatch({required int start, int maximumPositions = 4096}) {
    _requireActive();
    if (start < 0 || start > length) {
      throw RangeError.range(start, 0, length, 'start');
    }
    if (maximumPositions <= 0 || maximumPositions > 64 * 1024) {
      throw RangeError.range(
        maximumPositions,
        1,
        64 * 1024,
        'maximumPositions',
      );
    }
    final remaining = length - start;
    if (remaining == 0) {
      return Uint32List(0);
    }
    final capacity = remaining < maximumPositions
        ? remaining
        : maximumPositions;
    final output = calloc<Uint32>(capacity);
    final outputCount = calloc<IntPtr>();
    try {
      CryptoNativeJpegProbe._check(
        cvtStegoJpegCandidateSessionNext(
          _handle,
          start,
          output,
          capacity,
          outputCount,
        ),
        'jpeg_candidate_session_next',
      );
      final actual = outputCount.value;
      if (actual <= 0 || actual > capacity) {
        throw const CryptoNativeException(
          operation: 'jpeg_candidate_session_batch_length',
          code: 2,
        );
      }
      return Uint32List.fromList(output.asTypedList(actual));
    } finally {
      output.asTypedList(capacity).fillRange(0, capacity, 0);
      calloc.free(output);
      calloc.free(outputCount);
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
    CryptoNativeJpegProbe._check(
      cvtStegoJpegCandidateSessionDestroy(handle),
      'jpeg_candidate_session_destroy',
    );
  }

  void _requireActive() {
    if (_disposed) {
      throw StateError('Native JPEG candidate session is disposed.');
    }
  }
}
