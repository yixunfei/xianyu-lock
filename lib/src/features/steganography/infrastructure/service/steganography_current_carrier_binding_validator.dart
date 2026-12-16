import '../../domain/steganography_carrier_models.dart';
import '../wav_input_inspector.dart';
import '../wav_output_policy.dart';
import 'steganography_service_engine.dart';

/// Revalidates that a probed carrier still has the codec-specific structure
/// and output policy selected by the registry.
final class SteganographyCurrentCarrierBindingValidator {
  SteganographyCurrentCarrierBindingValidator({
    required this.codecId,
    required this.mediaKind,
  });

  static final SteganographyImageCarrierInspector _imageInspector =
      SteganographyImageCarrierInspector();
  static const SteganographyWavInputInspector _wavInspector =
      SteganographyWavInputInspector();

  final SteganographyCarrierCodecId codecId;
  final ToolboxSteganographyMediaKind mediaKind;

  void validate(Uint8List source, SteganographyCarrierProbeMatch probe) {
    if (probe.codecId != codecId ||
        probe.metadata.mediaKind != mediaKind ||
        probe.metadata.sourceBytes != source.length ||
        probe.inspectedBytes != source.length) {
      throw StateError('Carrier source no longer matches its probe.');
    }
    switch (codecId) {
      case SteganographyCarrierCodecId.rasterLsbV1:
        _validateRaster(source, probe);
      case SteganographyCarrierCodecId.jpegDctMatrixV1:
        _validateJpeg(source, probe);
      case SteganographyCarrierCodecId.pcmWavLsbV1:
        _validateWav(source, probe);
      case SteganographyCarrierCodecId.isoBmffAudioFreeLsbV1:
      case SteganographyCarrierCodecId.isoBmffVideoFreeLsbV1:
        _validateIsoBmff(source, probe);
      default:
        throw StateError('Unsupported current carrier codec: $codecId');
    }
  }

  void _validateJpeg(Uint8List source, SteganographyCarrierProbeMatch probe) {
    final nativeProbe = jpegCoefficientCarrier.probe(source);
    final capacity = jpegCoefficientCarrier.capacity(source);
    final usable =
        capacity.locatorSupported && capacity.payloadCapacityBytes >= 26;
    if (probe.metadata.detectedFormat.value != 'jpeg' ||
        probe.metadata.width != nativeProbe.width ||
        probe.metadata.height != nativeProbe.height ||
        probe.inspectedStructureEntries != nativeProbe.markerCount ||
        probe.capabilities.maxPayloadLayers != 1 ||
        probe.capabilities.maximumPayloadBytes !=
            (usable ? capacity.payloadCapacityBytes : null)) {
      throw StateError('JPEG carrier no longer matches its probe.');
    }
    _validateProfile(
      probe,
      id: 'jpeg-dct-matrix-v1',
      format: 'jpeg',
      extension: 'jpg',
      encodingLabel: 'JPEG quantized DCT matrix coding',
      normalizesInput: false,
      lossy: true,
    );
  }

  void _validateRaster(Uint8List source, SteganographyCarrierProbeMatch probe) {
    final extension = _imageInspector.sourceExtension(source);
    final info = _imageInspector.validateDecodableDimensions(
      source,
      failureMessage: 'Image carrier no longer matches its probe.',
    );
    final dimensions = _imageInspector.normalizedDimensions(
      source,
      info,
      failureMessage: 'Image carrier no longer matches its probe.',
    );
    if (probe.metadata.detectedFormat.value != extension ||
        probe.metadata.width != dimensions.width ||
        probe.metadata.height != dimensions.height) {
      throw StateError('Raster carrier no longer matches its probe.');
    }
    _validateProfile(
      probe,
      id: 'png-lsb-v1',
      format: 'png',
      extension: 'png',
      encodingLabel: 'PNG/RGBA8',
      normalizesInput: true,
      lossy: false,
    );
  }

  void _validateWav(Uint8List source, SteganographyCarrierProbeMatch probe) {
    final descriptor = _wavInspector.inspect(
      source,
      maxChunkScanCount: probe.inspectedStructureEntries,
      maxDecodedBytes: SteganographyLimits.maxTailCarrierBytes,
    );
    if (probe.metadata.detectedFormat.value != 'wav' ||
        probe.metadata.audioCodec?.value != descriptor.codecId.value ||
        probe.metadata.channelCount != descriptor.channels ||
        probe.metadata.sampleRate != descriptor.sampleRate ||
        probe.metadata.bitsPerSample != descriptor.bitsPerSample ||
        probe.inspectedStructureEntries != descriptor.chunkCount) {
      throw StateError('WAV carrier no longer matches its probe.');
    }
    final outputPolicy = SteganographyWavOutputPolicy.fromDescriptor(
      descriptor,
    );
    _validateProfile(
      probe,
      id: 'wav-pcm-lsb-v1',
      format: 'wav',
      extension: 'wav',
      encodingLabel: outputPolicy.encodingLabel,
      normalizesInput: outputPolicy.normalizesInput,
      lossy: outputPolicy.lossy,
    );
  }

  void _validateIsoBmff(
    Uint8List source,
    SteganographyCarrierProbeMatch probe,
  ) {
    final carrier = isoBmffCarrierParser.parse(
      source,
      mediaKind: mediaKind,
      maxStructureEntries: probe.inspectedStructureEntries,
    );
    final extension = mediaKind == ToolboxSteganographyMediaKind.audio
        ? carrier.defaultAudioExtension
        : carrier.defaultVideoExtension;
    if (probe.metadata.detectedFormat.value != 'iso-bmff' ||
        probe.inspectedStructureEntries != carrier.structureEntriesScanned) {
      throw StateError('ISO BMFF carrier no longer matches its probe.');
    }
    _validateProfile(
      probe,
      id: 'iso-bmff-${mediaKind.name}-free-lsb-v1',
      format: 'iso-bmff',
      extension: extension,
      encodingLabel: carrier.displayLabel,
      normalizesInput: false,
      lossy: false,
    );
  }

  void _validateProfile(
    SteganographyCarrierProbeMatch probe, {
    required String id,
    required String format,
    required String extension,
    required String encodingLabel,
    required bool normalizesInput,
    required bool lossy,
  }) {
    final profile = probe.capabilities.outputProfile;
    if (profile == null ||
        profile.id.value != id ||
        profile.format.value != format ||
        profile.extension != extension ||
        profile.encodingLabel != encodingLabel ||
        profile.normalizesInput != normalizesInput ||
        profile.lossy != lossy) {
      throw StateError('Carrier output profile does not match its codec.');
    }
  }
}
