import 'dart:typed_data';

import '../domain/steganography_models.dart';
import 'steganography_binary_codec.dart';

/// Strictly parsed fields from the fixed WAVEFORMATEXTENSIBLE extension.
final class SteganographyWavExtensibleFormat {
  const SteganographyWavExtensibleFormat({
    required this.unionValue,
    required this.channelMask,
    required this.subformatTag,
  });

  static const int extensionBytes = 22;
  static const int supportedSpeakerMask = 0x0003ffff;
  static const List<int> _waveSubformatTail = <int>[
    0x00,
    0x00,
    0x10,
    0x00,
    0x80,
    0x00,
    0x00,
    0xaa,
    0x00,
    0x38,
    0x9b,
    0x71,
  ];

  final int unionValue;
  final int channelMask;
  final int subformatTag;

  static SteganographyWavExtensibleFormat parse({
    required Uint8List bytes,
    required int extensionOffset,
    required int extensionSize,
    required int channels,
  }) {
    if (extensionSize != extensionBytes ||
        extensionOffset < 0 ||
        extensionOffset > bytes.length - extensionBytes) {
      _invalid('WAVE_FORMAT_EXTENSIBLE data is incomplete or ambiguous.');
    }
    final subformatTag = readUint32LittleEndian(bytes, extensionOffset + 6);
    if (subformatTag > 0xffff ||
        !rangeEqualsBytes(bytes, extensionOffset + 10, _waveSubformatTail)) {
      _invalid('WAVE extensible subformat GUID is unsupported.');
    }
    final channelMask = readUint32LittleEndian(bytes, extensionOffset + 2);
    if (!_isValidChannelMask(channelMask, channels)) {
      _invalid('WAVE extensible channel mask is inconsistent.');
    }
    return SteganographyWavExtensibleFormat(
      unionValue: readUint16LittleEndian(bytes, extensionOffset),
      channelMask: channelMask,
      subformatTag: subformatTag,
    );
  }

  static bool _isValidChannelMask(int channelMask, int channels) {
    if (channelMask == 0) {
      return true;
    }
    if (channels <= 0 ||
        channelMask & ~supportedSpeakerMask != 0 ||
        channelMask.bitLength > supportedSpeakerMask.bitLength) {
      return false;
    }
    var remaining = channelMask;
    var speakerCount = 0;
    while (remaining != 0) {
      speakerCount += remaining & 1;
      remaining >>= 1;
    }
    return speakerCount == channels;
  }
}

Never _invalid(String message) {
  throw ToolboxSteganographyException(
    message,
    code: ToolboxSteganographyErrorCode.invalidFormat,
  );
}
