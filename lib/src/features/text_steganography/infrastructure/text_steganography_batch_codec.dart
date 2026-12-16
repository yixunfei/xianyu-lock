import 'dart:convert';
import 'dart:typed_data';

import '../../../core/crypto/strict_utf8_validation.dart';
import '../domain/text_steganography_models.dart';

abstract final class TextSteganographyBatchCodec {
  static const List<int> _magic = <int>[
    0x43,
    0x56,
    0x54,
    0x54,
    0x42,
    0x31,
    0x30,
    0x31,
  ];
  static const int _headerBytes = 16;
  static const int _lengthBytes = 4;
  static const int maximumWireBytes =
      _headerBytes +
      TextSteganographyProfile.maximumCarriers * _lengthBytes +
      TextSteganographyProfile.maximumCarriers *
          TextSteganographyProfile.maximumCarrierUtf8Bytes;
  static const int maximumEncodedWireBound =
      maximumWireBytes + TextSteganographyProfile.maximumCarriers * 3;

  static Uint8List encode(List<String> carriers) {
    if (carriers.isEmpty ||
        carriers.length > TextSteganographyProfile.maximumCarriers) {
      throw ArgumentError.value(carriers.length, 'carriers.length');
    }
    final encoded = <Uint8List>[];
    var payloadBytes = 0;
    for (final carrier in carriers) {
      final length = StrictUtf8Validation.encodedLength(
        carrier,
        maximumBytes: TextSteganographyProfile.maximumCarrierUtf8Bytes,
      );
      if (length == 0) {
        throw ArgumentError.value(carrier, 'carriers', 'Carrier is empty.');
      }
      final bytes = Uint8List.fromList(utf8.encode(carrier));
      if (bytes.length != length) {
        throw StateError('Validated carrier UTF-8 length changed.');
      }
      encoded.add(bytes);
      payloadBytes += bytes.length;
    }
    final total = _headerBytes + carriers.length * _lengthBytes + payloadBytes;
    if (total > maximumWireBytes) {
      throw ArgumentError('Carrier batch exceeds the native wire limit.');
    }
    final output = Uint8List(total);
    final view = ByteData.sublistView(output);
    output.setRange(0, _magic.length, _magic);
    view.setUint32(8, carriers.length, Endian.little);
    var tableOffset = _headerBytes;
    var payloadOffset = _headerBytes + carriers.length * _lengthBytes;
    for (final bytes in encoded) {
      view.setUint32(tableOffset, bytes.length, Endian.little);
      output.setRange(payloadOffset, payloadOffset + bytes.length, bytes);
      tableOffset += _lengthBytes;
      payloadOffset += bytes.length;
    }
    return output;
  }

  static List<String> decode(Uint8List bytes) {
    if (bytes.length < _headerBytes || bytes.length > maximumWireBytes) {
      throw const FormatException('Invalid text carrier batch length.');
    }
    for (var index = 0; index < _magic.length; index += 1) {
      if (bytes[index] != _magic[index]) {
        throw const FormatException('Invalid text carrier batch magic.');
      }
    }
    final view = ByteData.sublistView(bytes);
    final count = view.getUint32(8, Endian.little);
    if (count == 0 ||
        count > TextSteganographyProfile.maximumCarriers ||
        view.getUint32(12, Endian.little) != 0) {
      throw const FormatException('Invalid text carrier batch header.');
    }
    final tableEnd = _headerBytes + count * _lengthBytes;
    if (tableEnd > bytes.length) {
      throw const FormatException('Truncated text carrier length table.');
    }
    final carriers = <String>[];
    var cursor = tableEnd;
    for (var index = 0; index < count; index += 1) {
      final length = view.getUint32(
        _headerBytes + index * _lengthBytes,
        Endian.little,
      );
      final end = cursor + length;
      if (length == 0 ||
          length > TextSteganographyProfile.maximumCarrierUtf8Bytes ||
          end > bytes.length) {
        throw const FormatException('Invalid text carrier byte length.');
      }
      carriers.add(
        utf8.decode(bytes.sublist(cursor, end), allowMalformed: false),
      );
      cursor = end;
    }
    if (cursor != bytes.length) {
      throw const FormatException('Trailing text carrier batch bytes.');
    }
    return List<String>.unmodifiable(carriers);
  }
}
