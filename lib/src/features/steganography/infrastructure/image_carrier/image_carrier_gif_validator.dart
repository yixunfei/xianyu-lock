import 'dart:typed_data';

import '../../domain/steganography_limits.dart';
import '../../domain/steganography_models.dart';
import '../steganography_binary_codec.dart';
import 'image_carrier_validation_support.dart';

final class SteganographyGifCarrierValidator {
  const SteganographyGifCarrierValidator(this._support);

  final SteganographyImageValidationSupport _support;

  bool matches(Uint8List bytes) {
    if (bytes.length < 6) {
      return false;
    }
    final signature = _support.asciiText(bytes, 0, 6);
    return signature == 'GIF87a' || signature == 'GIF89a';
  }

  void validateStatic(Uint8List bytes, String failureMessage) {
    final header = _readHeader(bytes, failureMessage);
    final state = _GifScanState(offset: header.dataOffset);
    while (state.offset < bytes.length) {
      state.entries += 1;
      _support.guardStructureEntries(state.entries);
      final marker = bytes[state.offset];
      if (marker == 0x3b) {
        state.offset += 1;
        state.sawTrailer = true;
        break;
      }
      if (marker == 0x00) {
        state.offset += 1;
      } else if (marker == 0x21) {
        state.offset = _skipSubBlocks(
          bytes,
          state.offset + 2,
          state,
          failureMessage,
          metadata: true,
        );
      } else {
        state.offset = _readFrame(
          bytes,
          state.offset,
          header,
          state,
          failureMessage,
        );
      }
    }
    if (!state.sawTrailer ||
        state.frames != 1 ||
        state.offset != bytes.length) {
      _support.throwInvalid(failureMessage);
    }
  }

  _GifHeader _readHeader(Uint8List bytes, String failureMessage) {
    if (bytes.length < 14) {
      _support.throwInvalid(failureMessage);
    }
    final width = readUint16LittleEndian(bytes, 6);
    final height = readUint16LittleEndian(bytes, 8);
    if (width <= 0 ||
        height <= 0 ||
        _support.exceedsPixelBudget(width, height)) {
      _support.throwDimensionLimit();
    }
    var offset = 13;
    final packed = bytes[10];
    if ((packed & 0x80) != 0) {
      offset += 3 * (1 << ((packed & 0x07) + 1));
      if (offset > bytes.length) {
        _support.throwInvalid(failureMessage);
      }
    }
    return _GifHeader(width: width, height: height, dataOffset: offset);
  }

  int _readFrame(
    Uint8List bytes,
    int offset,
    _GifHeader header,
    _GifScanState state,
    String failureMessage,
  ) {
    if (bytes[offset] != 0x2c || offset + 10 > bytes.length) {
      _support.throwInvalid(failureMessage);
    }
    state.frames += 1;
    if (state.frames > 1) {
      _support.throwAnimated();
    }
    final x = readUint16LittleEndian(bytes, offset + 1);
    final y = readUint16LittleEndian(bytes, offset + 3);
    final width = readUint16LittleEndian(bytes, offset + 5);
    final height = readUint16LittleEndian(bytes, offset + 7);
    if (width <= 0 ||
        height <= 0 ||
        _support.exceedsPixelBudget(width, height)) {
      _support.throwDimensionLimit();
    }
    if (x != 0 || y != 0 || width != header.width || height != header.height) {
      _support.throwInvalid(failureMessage);
    }
    final packed = bytes[offset + 9];
    var dataOffset = offset + 10;
    if ((packed & 0x80) != 0) {
      dataOffset += 3 * (1 << ((packed & 0x07) + 1));
      if (dataOffset > bytes.length) {
        _support.throwInvalid(failureMessage);
      }
    }
    if (dataOffset >= bytes.length) {
      _support.throwInvalid(failureMessage);
    }
    return _skipSubBlocks(
      bytes,
      dataOffset + 1,
      state,
      failureMessage,
      metadata: false,
    );
  }

  int _skipSubBlocks(
    Uint8List bytes,
    int start,
    _GifScanState state,
    String failureMessage, {
    required bool metadata,
  }) {
    var cursor = start;
    var entryMetadataBytes = 0;
    while (true) {
      if (cursor >= bytes.length) {
        _support.throwInvalid(failureMessage);
      }
      final length = bytes[cursor++];
      if (length == 0) {
        return cursor;
      }
      state.subBlocks += 1;
      if (state.subBlocks > SteganographyLimits.maxGifDataSubBlockCount) {
        throw const ToolboxSteganographyException(
          'Image carrier structure is too complex.',
          code: ToolboxSteganographyErrorCode.resourceLimit,
        );
      }
      if (cursor + length > bytes.length) {
        _support.throwInvalid(failureMessage);
      }
      if (metadata) {
        if (entryMetadataBytes >
            SteganographyLimits.maxImageMetadataChunkBytes - length) {
          _support.throwMetadataLimit();
        }
        entryMetadataBytes += length;
        state.metadataBytes = _support.checkedMetadataTotal(
          state.metadataBytes,
          length,
        );
      }
      cursor += length;
    }
  }
}

final class _GifHeader {
  const _GifHeader({
    required this.width,
    required this.height,
    required this.dataOffset,
  });

  final int width;
  final int height;
  final int dataOffset;
}

final class _GifScanState {
  _GifScanState({required this.offset});

  int offset;
  int entries = 0;
  int frames = 0;
  int subBlocks = 0;
  int metadataBytes = 0;
  bool sawTrailer = false;
}
