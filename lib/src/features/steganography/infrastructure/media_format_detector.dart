import 'dart:convert';
import 'dart:typed_data';

import 'steganography_binary_codec.dart';

/// Header-only media routing used before format-specific parsing.
abstract final class SteganographyMediaFormatDetector {
  static final List<int> _riffMagic = ascii.encode('RIFF');
  static final List<int> _aviMagic = ascii.encode('AVI ');
  static final List<int> _waveMagic = ascii.encode('WAVE');
  static final List<int> _flacMagic = ascii.encode('fLaC');
  static final List<int> _oggMagic = ascii.encode('OggS');
  static final List<int> _id3Magic = ascii.encode('ID3');
  static final List<int> _amrMagic = ascii.encode('#!AMR');
  static final List<int> _flvMagic = ascii.encode('FLV');

  static bool looksLikeWav(Uint8List bytes) {
    return bytes.length >= 12 &&
        rangeEqualsBytes(bytes, 0, _riffMagic) &&
        rangeEqualsBytes(bytes, 8, _waveMagic);
  }

  static bool looksLikeIsoBmff(Uint8List bytes) {
    if (bytes.length < 12 || _ascii(bytes, 4, 8) != 'ftyp') {
      return false;
    }
    final size32 = readUint32BigEndian(bytes, 0);
    if (size32 == 1) {
      if (bytes.length < 16) {
        return false;
      }
      final size64 = readUint64BigEndian(bytes, 8);
      return size64 >= 16 && size64 <= bytes.length;
    }
    return size32 == 0 || (size32 >= 8 && size32 <= bytes.length);
  }

  static bool looksLikeCompressedAudio(Uint8List bytes) {
    if (startsWithBytes(bytes, _id3Magic) ||
        startsWithBytes(bytes, _flacMagic) ||
        startsWithBytes(bytes, _oggMagic) ||
        startsWithBytes(bytes, _amrMagic)) {
      return true;
    }
    if (bytes.length >= 2) {
      final first = bytes[0];
      final second = bytes[1];
      final mp3FrameSync = first == 0xff && (second & 0xe0) == 0xe0;
      final aacAdtsSync = first == 0xff && (second & 0xf6) == 0xf0;
      if (mp3FrameSync || aacAdtsSync) {
        return true;
      }
    }
    return _looksLikeAsf(bytes) || _looksLikeAiff(bytes);
  }

  static bool looksLikeComplexVideoContainer(Uint8List bytes) {
    return _looksLikeMatroska(bytes) ||
        _looksLikeAsf(bytes) ||
        _looksLikeAvi(bytes) ||
        startsWithBytes(bytes, _flvMagic);
  }

  static bool _looksLikeAvi(Uint8List bytes) {
    return bytes.length >= 12 &&
        rangeEqualsBytes(bytes, 0, _riffMagic) &&
        rangeEqualsBytes(bytes, 8, _aviMagic);
  }

  static bool _looksLikeAiff(Uint8List bytes) {
    return bytes.length >= 12 &&
        _ascii(bytes, 0, 4) == 'FORM' &&
        <String>{'AIFF', 'AIFC'}.contains(_ascii(bytes, 8, 12));
  }

  static bool _looksLikeMatroska(Uint8List bytes) {
    return bytes.length >= 4 &&
        bytes[0] == 0x1a &&
        bytes[1] == 0x45 &&
        bytes[2] == 0xdf &&
        bytes[3] == 0xa3;
  }

  static bool _looksLikeAsf(Uint8List bytes) {
    const asfGuid = <int>[
      0x30,
      0x26,
      0xb2,
      0x75,
      0x8e,
      0x66,
      0xcf,
      0x11,
      0xa6,
      0xd9,
      0x00,
      0xaa,
      0x00,
      0x62,
      0xce,
      0x6c,
    ];
    return rangeEqualsBytes(bytes, 0, asfGuid);
  }

  static String _ascii(Uint8List bytes, int start, int end) {
    if (start < 0 || end > bytes.length || start >= end) {
      return '';
    }
    final chars = bytes.sublist(start, end);
    if (chars.any((byte) => byte < 0x20 || byte > 0x7e)) {
      return '';
    }
    return ascii.decode(chars);
  }
}
