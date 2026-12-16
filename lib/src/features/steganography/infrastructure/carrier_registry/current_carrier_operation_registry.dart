import '../../application/steganography_carrier_operation_registry.dart';
import '../../domain/steganography_carrier_models.dart';
import '../service/steganography_current_carrier_operation_adapters.dart';
import '../service/steganography_service_engine.dart';

/// Builds operation-port registrations for the current bounded-byte codecs.
abstract final class SteganographyCurrentCarrierOperationRegistry {
  static const List<SteganographyCarrierCodecId> codecIds =
      <SteganographyCarrierCodecId>[
        SteganographyCarrierCodecId.rasterLsbV1,
        SteganographyCarrierCodecId.jpegDctMatrixV1,
        SteganographyCarrierCodecId.pcmWavLsbV1,
        SteganographyCarrierCodecId.isoBmffAudioFreeLsbV1,
        SteganographyCarrierCodecId.isoBmffVideoFreeLsbV1,
      ];

  static SteganographyCarrierOperationRegistry<Uint8List, Uint8List> forEngine(
    SteganographyServiceEngine engine,
  ) {
    final adapters = <SteganographyCurrentCarrierOperationAdapter>[
      SteganographyCurrentCarrierOperationAdapter.raster(engine),
      SteganographyCurrentCarrierOperationAdapter.jpegDct(engine),
      SteganographyCurrentCarrierOperationAdapter.pcmWav(engine),
      SteganographyCurrentCarrierOperationAdapter.isoBmffAudio(engine),
      SteganographyCurrentCarrierOperationAdapter.isoBmffVideo(engine),
    ];
    return SteganographyCarrierOperationRegistry<Uint8List, Uint8List>(
      adapters.map(_backendFor),
    );
  }

  static SteganographyCarrierOperationBackend<Uint8List, Uint8List> _backendFor(
    SteganographyCurrentCarrierOperationAdapter adapter,
  ) {
    return SteganographyCarrierOperationBackend<Uint8List, Uint8List>(
      capacityEstimator: adapter,
      embedder: adapter,
      revealer: adapter,
      sanitizer: adapter,
      mediaKinds: <ToolboxSteganographyMediaKind>{adapter.mediaKind},
    );
  }
}
