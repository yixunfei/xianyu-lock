import 'dart:typed_data';

import '../../domain/steganography_limits.dart';
import 'image_carrier_validation_support.dart';

final class SteganographyJpegCarrierValidator {
  const SteganographyJpegCarrierValidator(this._support);

  final SteganographyImageValidationSupport _support;

  bool matches(Uint8List bytes) =>
      bytes.length >= 2 && bytes[0] == 0xff && bytes[1] == 0xd8;

  int validateStatic(
    Uint8List bytes,
    String failureMessage, {
    bool allowTrailingMetadata = false,
  }) {
    if (bytes.length < 4 || !matches(bytes)) {
      _support.throwInvalid(failureMessage);
    }
    final state = _JpegScanState(offset: 2);
    while (state.offset < bytes.length) {
      _seekMarker(bytes, state, failureMessage);
      if (state.offset >= bytes.length) {
        break;
      }
      final marker = bytes[state.offset++];
      if (_handleStandaloneMarker(marker, state, failureMessage)) {
        if (state.sawEnd) {
          break;
        }
        continue;
      }
      _readSegment(bytes, marker, state, failureMessage);
    }
    if (!state.sawEnd) {
      _support.throwInvalid(failureMessage);
    }
    final trailingBytes = bytes.length - state.offset;
    if (trailingBytes > SteganographyLimits.maxImageMetadataTotalBytes) {
      _support.throwMetadataLimit();
    }
    if (trailingBytes > 0 && !allowTrailingMetadata) {
      _support.throwInvalid(failureMessage);
    }
    return state.offset;
  }

  void _seekMarker(
    Uint8List bytes,
    _JpegScanState state,
    String failureMessage,
  ) {
    if (state.entropyData) {
      while (state.offset < bytes.length && bytes[state.offset] != 0xff) {
        state.offset += 1;
      }
    } else if (bytes[state.offset] != 0xff) {
      _support.throwInvalid(failureMessage);
    }
    while (state.offset < bytes.length && bytes[state.offset] == 0xff) {
      state.offset += 1;
    }
  }

  bool _handleStandaloneMarker(
    int marker,
    _JpegScanState state,
    String failureMessage,
  ) {
    if (marker == 0x00) {
      if (!state.entropyData) {
        _support.throwInvalid(failureMessage);
      }
      return true;
    }
    state.entries += 1;
    _support.guardStructureEntries(state.entries);
    if (marker == 0xd9) {
      state.sawEnd = true;
      return true;
    }
    if (marker == 0xd8) {
      _support.throwInvalid(failureMessage);
    }
    return marker == 0x01 || (marker >= 0xd0 && marker <= 0xd7);
  }

  void _readSegment(
    Uint8List bytes,
    int marker,
    _JpegScanState state,
    String failureMessage,
  ) {
    if (state.offset + 2 > bytes.length) {
      _support.throwInvalid(failureMessage);
    }
    final segmentLength = (bytes[state.offset] << 8) | bytes[state.offset + 1];
    if (segmentLength < 2 || segmentLength > bytes.length - state.offset) {
      _support.throwInvalid(failureMessage);
    }
    final dataLength = segmentLength - 2;
    final dataOffset = state.offset + 2;
    if (_isExifSegment(bytes, marker, dataOffset, dataLength) &&
        ++state.exifSegments > 1) {
      _support.throwInvalid(failureMessage);
    }
    if ((marker >= 0xe0 && marker <= 0xef) || marker == 0xfe) {
      state.metadataBytes = _support.checkedMetadataTotal(
        state.metadataBytes,
        dataLength,
      );
    }
    state.offset += segmentLength;
    state.entropyData = marker == 0xda;
  }

  bool _isExifSegment(Uint8List bytes, int marker, int offset, int length) {
    return marker == 0xe1 &&
        length >= 6 &&
        bytes[offset] == 0x45 &&
        bytes[offset + 1] == 0x78 &&
        bytes[offset + 2] == 0x69 &&
        bytes[offset + 3] == 0x66 &&
        bytes[offset + 4] == 0 &&
        bytes[offset + 5] == 0;
  }
}

final class _JpegScanState {
  _JpegScanState({required this.offset});

  int offset;
  int entries = 0;
  int metadataBytes = 0;
  int exifSegments = 0;
  bool entropyData = false;
  bool sawEnd = false;
}
