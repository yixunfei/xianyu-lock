import 'dart:typed_data';

import '../steganography_binary_codec.dart';
import 'image_carrier_validation_support.dart';

final class SteganographyWebpCarrierValidator {
  const SteganographyWebpCarrierValidator(this._support);

  static const Set<String> _metadataChunkTypes = <String>{
    'EXIF',
    'ICCP',
    'XMP ',
  };

  final SteganographyImageValidationSupport _support;

  bool matches(Uint8List bytes) {
    return bytes.length >= 12 &&
        _support.asciiText(bytes, 0, 4) == 'RIFF' &&
        _support.asciiText(bytes, 8, 12) == 'WEBP';
  }

  void validateStatic(Uint8List bytes, String failureMessage) {
    if (readUint32LittleEndian(bytes, 4) != bytes.length - 8) {
      _support.throwInvalid(failureMessage);
    }
    var offset = 12;
    var entries = 0;
    var metadataBytes = 0;
    var exifChunks = 0;
    while (offset + 8 <= bytes.length) {
      entries += 1;
      _support.guardStructureEntries(entries);
      final type = _support.asciiText(bytes, offset, offset + 4);
      final dataLength = readUint32LittleEndian(bytes, offset + 4);
      final dataOffset = offset + 8;
      final dataEnd = dataOffset + dataLength;
      final chunkEnd = dataEnd + (dataLength.isOdd ? 1 : 0);
      if (dataEnd < dataOffset ||
          chunkEnd < dataEnd ||
          chunkEnd > bytes.length) {
        _support.throwInvalid(failureMessage);
      }
      final animated =
          type == 'VP8X' && dataLength > 0 && (bytes[dataOffset] & 0x02) != 0;
      if (_metadataChunkTypes.contains(type)) {
        metadataBytes = _support.checkedMetadataTotal(
          metadataBytes,
          dataLength,
        );
      }
      if (type == 'EXIF' && ++exifChunks > 1) {
        _support.throwInvalid(failureMessage);
      }
      if (type == 'ANIM' || type == 'ANMF' || animated) {
        _support.throwAnimated();
      }
      offset = chunkEnd;
    }
    if (offset != bytes.length) {
      _support.throwInvalid(failureMessage);
    }
  }
}
