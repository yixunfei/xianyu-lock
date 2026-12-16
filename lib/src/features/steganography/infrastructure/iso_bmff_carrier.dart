import 'dart:convert';
import 'dart:typed_data';

import '../domain/steganography_models.dart';
import '../domain/steganography_limits.dart';
import 'steganography_binary_codec.dart';

/// Parsed top-level structure and track handlers for an ISO BMFF carrier.
final class SteganographyIsoBmffCarrier {
  const SteganographyIsoBmffCarrier({
    required this.majorBrand,
    required this.boxes,
    required this.handlerTypes,
    required this.structureEntriesScanned,
  });

  final String? majorBrand;
  final List<SteganographyIsoBmffBox> boxes;
  final Set<String> handlerTypes;
  final int structureEntriesScanned;

  String get displayLabel {
    final brand = majorBrand;
    return brand == null || brand.isEmpty ? 'ISO BMFF' : 'ISO BMFF $brand';
  }

  String get defaultAudioExtension => _defaultExtension(isAudio: true);
  String get defaultVideoExtension => _defaultExtension(isAudio: false);

  String _defaultExtension({required bool isAudio}) {
    final brand = majorBrand?.trim().toLowerCase();
    if (isAudio &&
        <String>{'m4a', 'm4b', 'm4p', 'f4a', 'f4b'}.contains(brand)) {
      return brand!;
    }
    if (!isAudio && (brand == 'm4v' || brand == 'f4v')) {
      return brand!;
    }
    if (brand != null && brand.startsWith('3gp')) {
      return '3gp';
    }
    if (brand != null && brand.startsWith('3g2')) {
      return '3g2';
    }
    if (brand == 'qt') {
      return 'mov';
    }
    return 'mp4';
  }
}

final class SteganographyIsoBmffFreeRegion {
  const SteganographyIsoBmffFreeRegion({
    required this.offset,
    required this.dataOffset,
    required this.dataLength,
  });

  final int offset;
  final int dataOffset;
  final int dataLength;

  int get dataEnd => dataOffset + dataLength;
}

final class SteganographyIsoBmffBox {
  const SteganographyIsoBmffBox({
    required this.offset,
    required this.size,
    required this.type,
    required this.dataOffset,
  });

  final int offset;
  final int size;
  final String type;
  final int dataOffset;

  int get end => offset + size;
  int get dataLength => size - (dataOffset - offset);
}

/// Fail-closed parser for the subset of ISO BMFF used by the carrier adapter.
final class SteganographyIsoBmffCarrierParser {
  const SteganographyIsoBmffCarrierParser();

  static const String unsupportedAudioMessage =
      'Unsupported audio format. Use WAV/PCM audio or ISO BMFF audio with existing free-space padding.';
  static const String unsupportedVideoMessage =
      'Unsupported video format. Use ISO BMFF video with existing free-space padding.';

  SteganographyIsoBmffCarrier parse(
    Uint8List carrierBytes, {
    required ToolboxSteganographyMediaKind mediaKind,
    int maxStructureEntries = SteganographyLimits.maxMp4StructureBoxScanCount,
  }) {
    if (maxStructureEntries <= 0) {
      throw ArgumentError.value(maxStructureEntries, 'maxStructureEntries');
    }
    _validateCarrierSize(carrierBytes);
    final unsupportedMessage = _unsupportedMessage(mediaKind);
    final budget = _IsoBmffBoxScanBudget(
      maxStructureEntries < SteganographyLimits.maxMp4StructureBoxScanCount
          ? maxStructureEntries
          : SteganographyLimits.maxMp4StructureBoxScanCount,
    );
    final boxes = _boxesInRange(
      carrierBytes,
      start: 0,
      end: carrierBytes.length,
      budget: budget,
      maxBoxes: SteganographyLimits.maxMp4TopLevelBoxes,
      unsupportedMessage: unsupportedMessage,
    );
    final majorBrand = _validateFileType(
      carrierBytes,
      boxes,
      unsupportedMessage,
    );
    final handlers = _readTrackHandlers(
      carrierBytes,
      boxes,
      budget,
      unsupportedMessage,
    );
    final requiredHandler = mediaKind == ToolboxSteganographyMediaKind.audio
        ? 'soun'
        : 'vide';
    if (!handlers.contains(requiredHandler)) {
      throw ToolboxSteganographyException(unsupportedMessage);
    }
    return SteganographyIsoBmffCarrier(
      majorBrand: majorBrand,
      boxes: List<SteganographyIsoBmffBox>.unmodifiable(boxes),
      handlerTypes: Set<String>.unmodifiable(handlers),
      structureEntriesScanned: budget.used,
    );
  }

  List<SteganographyIsoBmffFreeRegion> writableFreeRegions(
    SteganographyIsoBmffCarrier carrier, {
    required int minimumDataBytes,
  }) {
    return carrier.boxes
        .where(
          (box) => box.type == 'free' && box.dataLength >= minimumDataBytes,
        )
        .map(
          (box) => SteganographyIsoBmffFreeRegion(
            offset: box.offset,
            dataOffset: box.dataOffset,
            dataLength: box.dataLength,
          ),
        )
        .toList(growable: false);
  }

  void _validateCarrierSize(Uint8List bytes) {
    if (bytes.length > SteganographyLimits.maxTailCarrierBytes) {
      throw const ToolboxSteganographyException(
        'Source media is too large.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }

  String _unsupportedMessage(ToolboxSteganographyMediaKind mediaKind) {
    return switch (mediaKind) {
      ToolboxSteganographyMediaKind.audio => unsupportedAudioMessage,
      ToolboxSteganographyMediaKind.video => unsupportedVideoMessage,
      ToolboxSteganographyMediaKind.image => throw ArgumentError.value(
        mediaKind,
        'mediaKind',
      ),
    };
  }

  String _validateFileType(
    Uint8List bytes,
    List<SteganographyIsoBmffBox> boxes,
    String unsupportedMessage,
  ) {
    final fileTypes = boxes.where((box) => box.type == 'ftyp').toList();
    if (fileTypes.length != 1 || fileTypes.single.offset != 0) {
      throw ToolboxSteganographyException(unsupportedMessage);
    }
    final fileType = fileTypes.single;
    if (fileType.dataLength < 8 || (fileType.dataLength - 8) % 4 != 0) {
      throw ToolboxSteganographyException(unsupportedMessage);
    }
    final majorBrand = _ascii(
      bytes,
      fileType.dataOffset,
      fileType.dataOffset + 4,
    );
    if (majorBrand.trim().isEmpty) {
      throw ToolboxSteganographyException(unsupportedMessage);
    }
    for (
      var offset = fileType.dataOffset + 8;
      offset < fileType.end;
      offset += 4
    ) {
      if (_ascii(bytes, offset, offset + 4).trim().isEmpty) {
        throw ToolboxSteganographyException(unsupportedMessage);
      }
    }
    return majorBrand;
  }

  Set<String> _readTrackHandlers(
    Uint8List bytes,
    List<SteganographyIsoBmffBox> boxes,
    _IsoBmffBoxScanBudget budget,
    String unsupportedMessage,
  ) {
    final movieBoxes = boxes.where((box) => box.type == 'moov').toList();
    final hasMediaData = boxes.any(
      (box) => box.type == 'mdat' && box.dataLength > 0,
    );
    if (movieBoxes.length != 1 || !hasMediaData) {
      throw ToolboxSteganographyException(unsupportedMessage);
    }
    final movie = movieBoxes.single;
    final movieChildren = _boxesInRange(
      bytes,
      start: movie.dataOffset,
      end: movie.end,
      budget: budget,
      unsupportedMessage: unsupportedMessage,
    );
    final handlers = <String>{};
    for (final track in movieChildren.where((box) => box.type == 'trak')) {
      handlers.add(_readTrackHandler(bytes, track, budget, unsupportedMessage));
    }
    return handlers;
  }

  String _readTrackHandler(
    Uint8List bytes,
    SteganographyIsoBmffBox track,
    _IsoBmffBoxScanBudget budget,
    String unsupportedMessage,
  ) {
    final trackChildren = _boxesInRange(
      bytes,
      start: track.dataOffset,
      end: track.end,
      budget: budget,
      unsupportedMessage: unsupportedMessage,
    );
    final mediaBoxes = trackChildren
        .where((box) => box.type == 'mdia')
        .toList();
    if (mediaBoxes.length != 1) {
      throw ToolboxSteganographyException(unsupportedMessage);
    }
    final media = mediaBoxes.single;
    final mediaChildren = _boxesInRange(
      bytes,
      start: media.dataOffset,
      end: media.end,
      budget: budget,
      unsupportedMessage: unsupportedMessage,
    );
    final handlers = mediaChildren.where((box) => box.type == 'hdlr').toList();
    if (handlers.length != 1) {
      throw ToolboxSteganographyException(unsupportedMessage);
    }
    final handler = handlers.single;
    if (handler.dataLength < 12 || bytes[handler.dataOffset] != 0) {
      throw ToolboxSteganographyException(unsupportedMessage);
    }
    final type = _ascii(bytes, handler.dataOffset + 8, handler.dataOffset + 12);
    if (type.trim().isEmpty) {
      throw ToolboxSteganographyException(unsupportedMessage);
    }
    return type;
  }

  List<SteganographyIsoBmffBox> _boxesInRange(
    Uint8List bytes, {
    required int start,
    required int end,
    required _IsoBmffBoxScanBudget budget,
    required String unsupportedMessage,
    int? maxBoxes,
  }) {
    if (start < 0 || end < start || end > bytes.length) {
      throw ToolboxSteganographyException(unsupportedMessage);
    }
    final boxes = <SteganographyIsoBmffBox>[];
    var offset = start;
    while (offset < end) {
      if (maxBoxes != null && boxes.length >= maxBoxes) {
        throw const ToolboxSteganographyException(
          'ISO BMFF carrier structure is too complex.',
          code: ToolboxSteganographyErrorCode.resourceLimit,
        );
      }
      boxes.add(_readBox(bytes, offset, end, budget, unsupportedMessage));
      offset = boxes.last.end;
    }
    if (offset != end) {
      throw ToolboxSteganographyException(unsupportedMessage);
    }
    return boxes;
  }

  SteganographyIsoBmffBox _readBox(
    Uint8List bytes,
    int offset,
    int end,
    _IsoBmffBoxScanBudget budget,
    String unsupportedMessage,
  ) {
    if (end - offset < 8) {
      throw ToolboxSteganographyException(unsupportedMessage);
    }
    budget.consume();
    final size32 = readUint32BigEndian(bytes, offset);
    final type = _ascii(bytes, offset + 4, offset + 8);
    if (type.trim().isEmpty) {
      throw ToolboxSteganographyException(unsupportedMessage);
    }
    var headerLength = 8;
    var size = size32;
    if (size32 == 1) {
      if (end - offset < 16) {
        throw ToolboxSteganographyException(unsupportedMessage);
      }
      size = readUint64BigEndian(bytes, offset + 8);
      headerLength = 16;
    } else if (size32 == 0) {
      size = end - offset;
    }
    if (size < headerLength || size > end - offset) {
      throw ToolboxSteganographyException(unsupportedMessage);
    }
    return SteganographyIsoBmffBox(
      offset: offset,
      size: size,
      type: type,
      dataOffset: offset + headerLength,
    );
  }

  String _ascii(Uint8List bytes, int start, int end) {
    if (start < 0 || end > bytes.length || start >= end) {
      throw const ToolboxSteganographyException(
        'ISO BMFF carrier is damaged or incomplete.',
      );
    }
    final chars = bytes.sublist(start, end);
    if (chars.any((byte) => byte < 0x20 || byte > 0x7e)) {
      return '';
    }
    return ascii.decode(chars);
  }
}

final class _IsoBmffBoxScanBudget {
  _IsoBmffBoxScanBudget(this.maximum);

  final int maximum;
  int _used = 0;

  int get used => _used;

  void consume() {
    _used += 1;
    if (_used > maximum) {
      throw const ToolboxSteganographyException(
        'ISO BMFF carrier structure is too complex.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }
}
