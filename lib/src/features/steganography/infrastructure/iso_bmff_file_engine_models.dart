import 'dart:io';
import 'dart:typed_data';

import '../domain/steganography_models.dart';
import 'iso_bmff_carrier.dart';

final class SteganographyIsoBmffFileEmbedResult {
  const SteganographyIsoBmffFileEmbedResult({
    required this.file,
    required this.sourceBytes,
    required this.outputBytes,
    required this.payloadBytes,
    required this.capacityBytes,
    required this.outputExtension,
    required this.fingerprint,
    required this.carrierDetail,
  });

  final File file;
  final int sourceBytes;
  final int outputBytes;
  final int payloadBytes;
  final int capacityBytes;
  final String outputExtension;
  final ToolboxSteganographyCarrierFingerprint fingerprint;
  final String carrierDetail;
}

final class SteganographyIsoBmffFileReadResult {
  const SteganographyIsoBmffFileReadResult({
    required this.block,
    required this.slot,
    required this.region,
  });

  final Uint8List block;
  final int? slot;
  final SteganographyIsoBmffFreeRegion region;
}
