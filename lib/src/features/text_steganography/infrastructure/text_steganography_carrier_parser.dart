import 'dart:convert';
import 'dart:typed_data';

import 'package:unorm_dart/unorm_dart.dart' as unorm;

import '../domain/text_steganography_application_models.dart';
import '../domain/text_steganography_models.dart';

final class TextSteganographyCarrierParseResult {
  TextSteganographyCarrierParseResult({
    required List<String> carriers,
    required this.sourceBytes,
    required this.oversizedCarrierCount,
    required this.adjustments,
  }) : carriers = List<String>.unmodifiable(carriers);

  final List<String> carriers;
  final int sourceBytes;
  final int oversizedCarrierCount;
  final TextSteganographyCarrierAdjustments adjustments;
}

/// Incrementally parses public carriers with conservative formatting fixes.
///
/// Internal content and whitespace are never rewritten because they may carry
/// protocol state. Only invalid framing around each carrier is adjusted.
final class TextSteganographyCarrierParser {
  TextSteganographyCarrierParser({
    required this.maximumSourceBytes,
    required this.maximumEntries,
  }) : assert(maximumSourceBytes > 0),
       assert(maximumEntries > 0);

  final int maximumSourceBytes;
  final int maximumEntries;
  final List<String> _carriers = <String>[];
  final List<int> _line = <int>[];
  final List<int> _prefix = <int>[];

  var _sourceBytes = 0;
  var _physicalLine = 1;
  var _blankLinesRemoved = 0;
  var _trimmedLines = 0;
  var _nfcNormalizedLines = 0;
  var _normalizedLineEndings = 0;
  var _oversizedCarrierCount = 0;
  var _prefixResolved = false;
  var _pendingCr = false;
  var _bomRemoved = false;
  var _finished = false;

  void add(Uint8List bytes) {
    if (_finished) {
      throw StateError('Text carrier parser is already finished.');
    }
    _sourceBytes += bytes.length;
    if (_sourceBytes > maximumSourceBytes) {
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.carrierLimit,
      );
    }
    for (final byte in bytes) {
      if (!_prefixResolved) {
        _prefix.add(byte);
        if (_prefix.length == 3) {
          _resolvePrefix();
        }
      } else {
        _addByte(byte);
      }
    }
  }

  TextSteganographyCarrierParseResult finish() {
    if (_finished) {
      throw StateError('Text carrier parser is already finished.');
    }
    _finished = true;
    _resolvePrefix();
    if (_pendingCr) {
      _pendingCr = false;
      _normalizedLineEndings += 1;
      _finishLine();
    } else if (_line.isNotEmpty) {
      _finishLine();
    }
    if (_carriers.isEmpty) {
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.emptyCarrier,
        line: 1,
      );
    }
    return TextSteganographyCarrierParseResult(
      carriers: _carriers,
      sourceBytes: _sourceBytes,
      oversizedCarrierCount: _oversizedCarrierCount,
      adjustments: TextSteganographyCarrierAdjustments(
        bomRemoved: _bomRemoved,
        blankLinesRemoved: _blankLinesRemoved,
        boundaryWhitespaceTrimmedLines: _trimmedLines,
        nfcNormalizedLines: _nfcNormalizedLines,
        normalizedLineEndings: _normalizedLineEndings,
      ),
    );
  }

  void _resolvePrefix() {
    if (_prefixResolved) {
      return;
    }
    _prefixResolved = true;
    if (_prefix.length == 3 &&
        _prefix[0] == 0xef &&
        _prefix[1] == 0xbb &&
        _prefix[2] == 0xbf) {
      _bomRemoved = true;
      _prefix.clear();
      return;
    }
    final buffered = List<int>.of(_prefix);
    _prefix.clear();
    for (final byte in buffered) {
      _addByte(byte);
    }
  }

  void _addByte(int byte) {
    if (_pendingCr) {
      _pendingCr = false;
      _normalizedLineEndings += 1;
      _finishLine();
      if (byte == 0x0a) {
        return;
      }
    }
    if (byte == 0x0d) {
      _pendingCr = true;
    } else if (byte == 0x0a) {
      _finishLine();
    } else {
      _line.add(byte);
    }
  }

  void _finishLine() {
    final lineNumber = _physicalLine;
    _physicalLine += 1;
    final raw = utf8.decode(_line, allowMalformed: false);
    _line.clear();
    final trimmed = _trimAsciiBoundaryWhitespace(raw);
    if (trimmed.isEmpty) {
      _blankLinesRemoved += 1;
      return;
    }
    if (trimmed != raw) {
      _trimmedLines += 1;
    }
    final normalized = unorm.nfc(trimmed);
    if (normalized != trimmed) {
      _nfcNormalizedLines += 1;
    }
    if (utf8.encode(normalized).length >
        TextSteganographyProfile.maximumCarrierUtf8Bytes) {
      _oversizedCarrierCount += 1;
    }
    _carriers.add(normalized);
    if (_carriers.length > maximumEntries) {
      throw TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.carrierLimit,
        line: lineNumber,
      );
    }
  }
}

String _trimAsciiBoundaryWhitespace(String value) {
  var start = 0;
  var end = value.length;
  while (start < end && _isAsciiBoundaryWhitespace(value.codeUnitAt(start))) {
    start += 1;
  }
  while (end > start && _isAsciiBoundaryWhitespace(value.codeUnitAt(end - 1))) {
    end -= 1;
  }
  return start == 0 && end == value.length
      ? value
      : value.substring(start, end);
}

bool _isAsciiBoundaryWhitespace(int codeUnit) =>
    codeUnit == 0x20 || codeUnit == 0x09;
