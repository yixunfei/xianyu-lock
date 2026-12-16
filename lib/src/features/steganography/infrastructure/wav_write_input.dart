import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';
import '../domain/steganography_limits.dart';
import '../domain/steganography_models.dart';
import '../domain/steganography_wav_models.dart';
import 'wav_carrier.dart';
import 'wav_input_inspector.dart';
import 'wav_output_policy.dart';
import 'wav_pcm16_normalizer.dart';

/// Borrowed PCM input or owned normalized PCM16 input for one write operation.
final class SteganographyWavWriteInput {
  SteganographyWavWriteInput._({
    required this.bytes,
    required this.carrier,
    required this.sourceDescriptor,
    required this.outputPolicy,
    required this.normalization,
  }) {
    if (outputPolicy.normalizesInput != (normalization != null)) {
      throw ArgumentError('WAV write input does not match its output policy.');
    }
  }

  final Uint8List bytes;
  final SteganographyWavCarrier carrier;
  final SteganographyWavInputDescriptor sourceDescriptor;
  final SteganographyWavOutputPolicy outputPolicy;
  final SteganographyWavNormalizationResult? normalization;
  bool _disposed = false;

  bool get normalized => outputPolicy.normalizesInput;

  int get originalSourceBytes => sourceDescriptor.carrierBytes;

  String get carrierLabel => outputPolicy.carrierLabel;

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    if (normalized) {
      wipeSensitiveListBestEffort(bytes);
    }
  }
}

/// Strict write admission shared by synchronous and operation-port paths.
final class SteganographyWavWriteInputAdapter {
  SteganographyWavWriteInputAdapter({
    this.inspector = const SteganographyWavInputInspector(),
    SteganographyWavPcm16Normalizer? normalizer,
  }) : normalizer = normalizer ?? SteganographyWavPcm16Normalizer();

  final SteganographyWavInputInspector inspector;
  final SteganographyWavPcm16Normalizer normalizer;

  SteganographyWavWriteInput prepare(
    Uint8List source, {
    int maxChunkScanCount = SteganographyLimits.maxWavChunkScanCount,
    int maxOutputBytes = SteganographyLimits.maxTailCarrierBytes,
  }) {
    final descriptor = inspector.inspect(
      source,
      maxChunkScanCount: maxChunkScanCount,
      maxDecodedBytes: maxOutputBytes,
    );
    final outputPolicy = SteganographyWavOutputPolicy.fromDescriptor(
      descriptor,
    );
    if (!outputPolicy.normalizesInput) {
      return SteganographyWavWriteInput._(
        bytes: source,
        carrier: _pcmCarrier(descriptor),
        sourceDescriptor: descriptor,
        outputPolicy: outputPolicy,
        normalization: null,
      );
    }
    if (!normalizer.canNormalize(descriptor.codecId)) {
      throw const ToolboxSteganographyException(
        'WAV decoder is unavailable.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    final normalized = normalizer.normalizeInspected(
      source,
      descriptor,
      maxOutputBytes: maxOutputBytes,
    );
    return SteganographyWavWriteInput._(
      bytes: normalized.bytes,
      carrier: _pcmCarrier(normalized.output),
      sourceDescriptor: descriptor,
      outputPolicy: outputPolicy,
      normalization: normalized,
    );
  }
}

SteganographyWavCarrier _pcmCarrier(
  SteganographyWavInputDescriptor descriptor,
) {
  if (descriptor.codecId != SteganographyWavCodecId.pcm ||
      descriptor.bitsPerSample % 8 != 0) {
    throw ArgumentError('PCM WAV descriptor is required.');
  }
  final bytesPerSample = descriptor.bitsPerSample ~/ 8;
  return SteganographyWavCarrier(
    carrierLength: descriptor.carrierBytes,
    dataOffset: descriptor.dataOffset,
    dataLength: descriptor.dataLength,
    channels: descriptor.channels,
    sampleRate: descriptor.sampleRate,
    blockAlign: descriptor.blockAlign,
    bitsPerSample: descriptor.bitsPerSample,
    bytesPerSample: bytesPerSample,
    sampleCount: descriptor.dataLength ~/ bytesPerSample,
    chunkCount: descriptor.chunkCount,
  );
}
