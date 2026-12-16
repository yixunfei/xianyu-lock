import 'dart:convert';
import 'dart:typed_data';

import '../steganography_binary_codec.dart';
import '../../domain/steganography_models.dart';
import 'image_carrier_validation_support.dart';

final class SteganographyPngCarrierValidator {
  const SteganographyPngCarrierValidator(this._support);

  static const List<int> signature = <int>[137, 80, 78, 71, 13, 10, 26, 10];

  final SteganographyImageValidationSupport _support;

  bool matches(Uint8List bytes) => startsWithBytes(bytes, signature);

  void validateDimensions(Uint8List bytes, {required String failureMessage}) {
    if (!matches(bytes)) {
      return;
    }
    if (bytes.length < 33) {
      throw ToolboxSteganographyException(failureMessage);
    }
    final headerLength = _support.readPngUint32(bytes, 8);
    final chunkType = ascii.decode(bytes.sublist(12, 16), allowInvalid: true);
    if (headerLength != 13 || chunkType != 'IHDR') {
      throw ToolboxSteganographyException(failureMessage);
    }
    final width = _support.readPngUint32(bytes, 16);
    final height = _support.readPngUint32(bytes, 20);
    if (width <= 0 ||
        height <= 0 ||
        _support.exceedsPixelBudget(width, height)) {
      _support.throwDimensionLimit();
    }
  }

  void validateStatic(Uint8List bytes, String failureMessage) {
    var offset = 8;
    var entries = 0;
    var metadataBytes = 0;
    var exifChunks = 0;
    var sawEnd = false;
    while (offset + 12 <= bytes.length) {
      entries += 1;
      _support.guardStructureEntries(entries);
      final dataLength = _support.readPngUint32(bytes, offset);
      final dataOffset = offset + 8;
      final dataEnd = dataOffset + dataLength;
      final chunkEnd = dataEnd + 4;
      if (dataEnd < dataOffset ||
          chunkEnd < dataEnd ||
          chunkEnd > bytes.length) {
        _support.throwInvalid(failureMessage);
      }
      final type = ascii.decode(
        bytes.sublist(offset + 4, offset + 8),
        allowInvalid: true,
      );
      if (type == 'eXIf' && ++exifChunks > 1) {
        _support.throwInvalid(failureMessage);
      }
      if ((bytes[offset + 4] & 0x20) != 0) {
        if (type == 'iCCP' || type == 'zTXt' || type == 'iTXt') {
          throw const ToolboxSteganographyException(
            'Compressed image metadata is not supported for steganography carriers.',
            code: ToolboxSteganographyErrorCode.resourceLimit,
          );
        }
        metadataBytes = _support.checkedMetadataTotal(
          metadataBytes,
          dataLength,
        );
      }
      if (type == 'acTL' || type == 'fcTL' || type == 'fdAT') {
        _support.throwAnimated();
      }
      offset = chunkEnd;
      if (type == 'IEND') {
        if (dataLength != 0) {
          _support.throwInvalid(failureMessage);
        }
        sawEnd = true;
        break;
      }
    }
    if (!sawEnd || offset != bytes.length) {
      _support.throwInvalid(failureMessage);
    }
  }
}
