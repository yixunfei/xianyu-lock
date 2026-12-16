import '../../application/steganography_carrier_ports.dart';
import '../../domain/steganography_carrier_models.dart';
import '../../domain/steganography_wav_models.dart';
import '../wav_pcm16_normalizer.dart';
import 'steganography_current_carrier_binding_validator.dart';
import 'steganography_service_engine.dart';
import 'steganography_service_operations.dart';

/// Codec-bound adapter for the current bounded in-memory carrier engines.
///
/// The legacy synchronous engine remains the implementation source of truth.
/// This adapter adds asynchronous application ports and rebinds every request
/// to the codec-specific facts returned by content probing.
final class SteganographyCurrentCarrierOperationAdapter
    implements
        SteganographyCarrierCapacityEstimator<Uint8List>,
        SteganographyCarrierEmbedder<Uint8List, Uint8List>,
        SteganographyCarrierRevealer<Uint8List>,
        SteganographyCarrierSanitizer<Uint8List, Uint8List> {
  SteganographyCurrentCarrierOperationAdapter.raster(this._engine)
    : codecId = SteganographyCarrierCodecId.rasterLsbV1,
      mediaKind = ToolboxSteganographyMediaKind.image;

  SteganographyCurrentCarrierOperationAdapter.jpegDct(this._engine)
    : codecId = SteganographyCarrierCodecId.jpegDctMatrixV1,
      mediaKind = ToolboxSteganographyMediaKind.image;

  SteganographyCurrentCarrierOperationAdapter.pcmWav(this._engine)
    : codecId = SteganographyCarrierCodecId.pcmWavLsbV1,
      mediaKind = ToolboxSteganographyMediaKind.audio;

  SteganographyCurrentCarrierOperationAdapter.isoBmffAudio(this._engine)
    : codecId = SteganographyCarrierCodecId.isoBmffAudioFreeLsbV1,
      mediaKind = ToolboxSteganographyMediaKind.audio;

  SteganographyCurrentCarrierOperationAdapter.isoBmffVideo(this._engine)
    : codecId = SteganographyCarrierCodecId.isoBmffVideoFreeLsbV1,
      mediaKind = ToolboxSteganographyMediaKind.video;

  static final SteganographyWavWriteInputAdapter _wavWriteInputAdapter =
      SteganographyWavWriteInputAdapter();

  final SteganographyServiceEngine _engine;
  late final SteganographyCurrentCarrierBindingValidator _bindingValidator =
      SteganographyCurrentCarrierBindingValidator(
        codecId: codecId,
        mediaKind: mediaKind,
      );

  @override
  final SteganographyCarrierCodecId codecId;
  final ToolboxSteganographyMediaKind mediaKind;

  @override
  Future<SteganographyCarrierCapacityEstimate> estimateCapacity(
    SteganographyCarrierCapacityRequest<Uint8List> request,
  ) async {
    _validateSourceBinding(request.source, request.probe);
    _requireOperation(request.probe, SteganographyCarrierOperation.capacity);
    final writeInput = _prepareNormalizedWriteInput(
      request.source,
      request.probe,
    );
    try {
      return _estimateBoundCapacity(
        request,
        operationSource: writeInput?.bytes ?? request.source,
        reportedSource: request.source,
      );
    } finally {
      writeInput?.dispose();
    }
  }

  @override
  Future<SteganographyCarrierEmbedOutcome<Uint8List>> embed(
    SteganographyCarrierEmbedRequest<Uint8List> request,
  ) async {
    _validateSourceBinding(request.source, request.probe);
    _requireOperation(request.probe, SteganographyCarrierOperation.embed);
    final writeInput = _prepareNormalizedWriteInput(
      request.source,
      request.probe,
    );
    final operationSource = writeInput?.bytes ?? request.source;
    try {
      final capacity = _estimateBoundCapacity(
        SteganographyCarrierCapacityRequest<Uint8List>(
          source: request.source,
          probe: request.probe,
          layout: request.layout,
        ),
        operationSource: operationSource,
        reportedSource: request.source,
      );
      final result = request.dualLayer
          ? _embedDual(request, operationSource)
          : _embedSingle(request, operationSource);
      final profile = request.probe.capabilities.outputProfile!;
      _validateEmbedResult(
        request,
        result,
        profile,
        capacity,
        operationSource.length,
      );
      return SteganographyCarrierEmbedOutcome<Uint8List>(
        output: result.bytes,
        report: SteganographyCarrierProcessingReport(
          codecId: codecId,
          outputProfile: profile,
          capacity: capacity,
          sourceBytes: request.source.length,
          outputBytes: result.bytes.length,
          detailCode: '${codecId.value}-embed-complete',
        ),
      );
    } finally {
      writeInput?.dispose();
    }
  }

  @override
  Future<SteganographyCarrierRevealOutcome> reveal(
    SteganographyCarrierRevealRequest<Uint8List> request,
  ) async {
    _validateSourceBinding(request.source, request.probe);
    _requireOperation(request.probe, SteganographyCarrierOperation.reveal);
    final prepared = _engine.extractPreparedRevealWithLocator(
      mediaKind: mediaKind,
      carrierBytes: request.source,
      plan: request.plan,
      locator: request.locator,
    );
    return SteganographyCarrierRevealOutcome(
      codecId: codecId,
      prepared: prepared,
      detailCode: '${codecId.value}-reveal-prepared',
    );
  }

  @override
  Future<SteganographyCarrierSanitizeOutcome<Uint8List>> sanitize(
    SteganographyCarrierSanitizeRequest<Uint8List> request,
  ) async {
    _validateSourceBinding(request.source, request.probe);
    _requireOperation(request.probe, SteganographyCarrierOperation.sanitize);
    final result = _engine.stripPreparedWithLocator(
      mediaKind: mediaKind,
      carrierBytes: request.source,
      plan: request.plan,
      locator: request.locator,
    );
    final profile = request.probe.capabilities.outputProfile!;
    if (result.outputExtension != profile.extension || result.bytes.isEmpty) {
      throw StateError('Carrier sanitizer changed its output profile.');
    }
    return SteganographyCarrierSanitizeOutcome<Uint8List>(
      output: result.bytes,
      removed: result.removed,
      codecId: codecId,
      outputProfile: profile,
      sourceBytes: request.source.length,
      outputBytes: result.bytes.length,
      detailCode: '${codecId.value}-sanitize-complete',
    );
  }

  SteganographyCarrierCapacityEstimate _estimateBoundCapacity(
    SteganographyCarrierCapacityRequest<Uint8List> request, {
    required Uint8List operationSource,
    required Uint8List reportedSource,
  }) {
    final layout = request.layout;
    final check = layout.dualLayer
        ? _engine.checkDualCapacity(
            mediaKind: mediaKind,
            carrierBytes: operationSource,
            coverRequiredBytes: layout.primaryBytes,
            hiddenRequiredBytes: layout.hiddenBytes!,
          )
        : _checkSingleCapacity(operationSource, layout.primaryBytes);
    return SteganographyCarrierCapacityEstimate(
      codecId: codecId,
      layout: layout,
      primaryCapacityBytes: layout.dualLayer
          ? check.coverCapacityBytes!
          : check.capacityBytes,
      hiddenCapacityBytes: layout.dualLayer ? check.hiddenCapacityBytes! : null,
      minimumCarrierBytes: check.minimumCarrierBytes,
      minimumPixels: check.minimumPixels,
      quality: _qualityEstimate(request.probe),
      resources: _resourceEstimate(reportedSource, request.probe),
    );
  }

  ToolboxSteganographyCapacityCheck _checkSingleCapacity(
    Uint8List source,
    int requiredBytes,
  ) {
    return switch (mediaKind) {
      ToolboxSteganographyMediaKind.image => _engine.checkSingleImageCapacity(
        carrierBytes: source,
        requiredBytes: requiredBytes,
      ),
      ToolboxSteganographyMediaKind.audio => _engine.checkAudioCapacity(
        carrierBytes: source,
        requiredBytes: requiredBytes,
      ),
      ToolboxSteganographyMediaKind.video => _engine.checkVideoCapacity(
        carrierBytes: source,
        requiredBytes: requiredBytes,
      ),
    };
  }

  ToolboxSteganographyEmbedResult _embedSingle(
    SteganographyCarrierEmbedRequest<Uint8List> request,
    Uint8List operationSource,
  ) {
    return _engine.embedPreparedSingle(
      mediaKind: mediaKind,
      carrierBytes: operationSource,
      payload: request.primaryPayload,
      locator: request.primaryLocator,
      sourceExtension: request.probe.metadata.detectedFormat.value,
      carrierProtectionMode: request.protectionMode,
      allowCarrierOverwrite: request.allowCarrierOverwrite,
    );
  }

  ToolboxSteganographyEmbedResult _embedDual(
    SteganographyCarrierEmbedRequest<Uint8List> request,
    Uint8List operationSource,
  ) {
    return _engine.embedPreparedDual(
      mediaKind: mediaKind,
      carrierBytes: operationSource,
      coverPayload: request.primaryPayload,
      hiddenPayload: request.hiddenPayload!,
      coverLocator: request.primaryLocator,
      hiddenLocator: request.hiddenLocator!,
      sourceExtension: request.probe.metadata.detectedFormat.value,
      carrierProtectionMode: request.protectionMode,
      allowCarrierOverwrite: request.allowCarrierOverwrite,
    );
  }

  void _validateEmbedResult(
    SteganographyCarrierEmbedRequest<Uint8List> request,
    ToolboxSteganographyEmbedResult result,
    SteganographyCarrierOutputProfile profile,
    SteganographyCarrierCapacityEstimate capacity,
    int engineSourceBytes,
  ) {
    if (result.outputExtension != profile.extension ||
        result.sourceBytes != engineSourceBytes ||
        result.outputBytes != result.bytes.length ||
        result.payloadBytes != request.layout.totalBytes ||
        result.capacityBytes != capacity.totalCapacityBytes) {
      throw StateError('Carrier embed result is inconsistent.');
    }
  }

  void _validateSourceBinding(
    Uint8List source,
    SteganographyCarrierProbeMatch probe,
  ) {
    _bindingValidator.validate(source, probe);
  }

  SteganographyCarrierQualityEstimate _qualityEstimate(
    SteganographyCarrierProbeMatch probe,
  ) {
    return switch (codecId) {
      SteganographyCarrierCodecId.rasterLsbV1 =>
        SteganographyCarrierQualityEstimate(
          impact: SteganographyCarrierQualityImpact.sampleDomain,
          requiresReencode: true,
          disclosureCode: 'fragile-raster-lsb',
        ),
      SteganographyCarrierCodecId.jpegDctMatrixV1 =>
        SteganographyCarrierQualityEstimate(
          impact: SteganographyCarrierQualityImpact.transformDomain,
          requiresReencode: true,
          disclosureCode: 'fragile-jpeg-quantized-dct-matrix-coding',
        ),
      SteganographyCarrierCodecId.pcmWavLsbV1 =>
        SteganographyCarrierQualityEstimate(
          impact: SteganographyCarrierQualityImpact.sampleDomain,
          requiresReencode: _wavProbeNormalizesInput(probe),
          disclosureCode: _wavProbeNormalizesInput(probe)
              ? '${probe.metadata.audioCodec!.value}-to-pcm16-and-fragile-pcm-sample-lsb'
              : 'fragile-pcm-sample-lsb',
          maximumMutationRatio: wavMaxStegoSampleRatio,
        ),
      _ => SteganographyCarrierQualityEstimate(
        impact: SteganographyCarrierQualityImpact.carrierStructureOnly,
        requiresReencode: false,
        disclosureCode: 'fragile-iso-bmff-free-box-lsb',
        maximumMutationRatio: mp4FreeBoxMaxStegoByteRatio,
      ),
    };
  }

  SteganographyCarrierResourceEstimate _resourceEstimate(
    Uint8List source,
    SteganographyCarrierProbeMatch probe,
  ) {
    if (codecId == SteganographyCarrierCodecId.rasterLsbV1) {
      final pixels = probe.metadata.width! * probe.metadata.height!;
      return SteganographyCarrierResourceEstimate(
        fullDecodeRequired: true,
        fullEncodeRequired: true,
        peakMemoryBytes: source.length + (pixels * 8),
      );
    }
    if (codecId == SteganographyCarrierCodecId.jpegDctMatrixV1) {
      final nativeProbe = jpegCoefficientCarrier.probe(source);
      return SteganographyCarrierResourceEstimate(
        fullDecodeRequired: true,
        fullEncodeRequired: true,
        peakMemoryBytes:
            (source.length * 3) + nativeProbe.estimatedCoefficientBytes,
      );
    }
    if (_wavProbeNormalizesInput(probe)) {
      final bitsPerSample = probe.metadata.bitsPerSample!;
      final normalizedUpperBound =
          SteganographyWavPcm16Normalizer.pcm16HeaderBytes +
          (((source.length * 16) + bitsPerSample - 1) ~/ bitsPerSample);
      final wavCodec = SteganographyWavCodecId(
        probe.metadata.audioCodec!.value,
      );
      final nativeScratch = _wavWriteInputAdapter.normalizer
          .nativeScratchBytesFor(wavCodec);
      final normalizationPeak =
          source.length + normalizedUpperBound + nativeScratch;
      final embedPeak = source.length + (normalizedUpperBound * 2);
      return SteganographyCarrierResourceEstimate(
        fullDecodeRequired: true,
        fullEncodeRequired: true,
        peakMemoryBytes: normalizationPeak > embedPeak
            ? normalizationPeak
            : embedPeak,
      );
    }
    return SteganographyCarrierResourceEstimate(
      fullDecodeRequired: false,
      fullEncodeRequired: false,
      peakMemoryBytes: source.length * 2,
    );
  }

  SteganographyWavWriteInput? _prepareNormalizedWriteInput(
    Uint8List source,
    SteganographyCarrierProbeMatch probe,
  ) {
    if (codecId != SteganographyCarrierCodecId.pcmWavLsbV1 ||
        !_wavProbeNormalizesInput(probe)) {
      return null;
    }
    return _wavWriteInputAdapter.prepare(
      source,
      maxChunkScanCount: probe.inspectedStructureEntries,
    );
  }

  void _requireOperation(
    SteganographyCarrierProbeMatch probe,
    SteganographyCarrierOperation operation,
  ) {
    if (!probe.capabilities.supports(operation)) {
      throw StateError('Carrier operation is unavailable for this source.');
    }
  }

  bool _wavProbeNormalizesInput(SteganographyCarrierProbeMatch probe) {
    return codecId == SteganographyCarrierCodecId.pcmWavLsbV1 &&
        probe.metadata.audioCodec?.value != 'wav-pcm';
  }
}
