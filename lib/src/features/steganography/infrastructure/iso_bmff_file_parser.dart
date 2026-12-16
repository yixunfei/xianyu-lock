import 'dart:convert';
import 'dart:io';

import '../domain/steganography_limits.dart';
import '../domain/steganography_models.dart';
import 'iso_bmff_carrier.dart';
import 'steganography_binary_codec.dart';

/// A validated regular file used by the streaming ISO BMFF backend.
final class SteganographyIsoBmffFileSource {
  const SteganographyIsoBmffFileSource({
    required this.file,
    required this.length,
  });

  final File file;
  final int length;

  static Future<SteganographyIsoBmffFileSource> open(File input) async {
    final absolute = input.absolute;
    final type = await FileSystemEntity.type(absolute.path, followLinks: false);
    if (type != FileSystemEntityType.file) {
      throw const ToolboxSteganographyException(
        'Media source is not a regular file.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    final length = await absolute.length();
    if (length <= 0 || length > SteganographyLimits.maxMediaFileCarrierBytes) {
      throw const ToolboxSteganographyException(
        'Media source exceeds the resource limit.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    return SteganographyIsoBmffFileSource(file: absolute, length: length);
  }
}

final class SteganographyIsoBmffFileCarrier {
  const SteganographyIsoBmffFileCarrier({
    required this.source,
    required this.majorBrand,
    required this.boxes,
    required this.handlerTypes,
    required this.structureEntriesScanned,
  });

  final SteganographyIsoBmffFileSource source;
  final String majorBrand;
  final List<SteganographyIsoBmffBox> boxes;
  final Set<String> handlerTypes;
  final int structureEntriesScanned;

  String get displayLabel => 'ISO BMFF $majorBrand';
  String get defaultAudioExtension => _extension(true);
  String get defaultVideoExtension => _extension(false);

  String _extension(bool audio) {
    final brand = majorBrand.trim().toLowerCase();
    if (audio && <String>{'m4a', 'm4b', 'm4p', 'f4a', 'f4b'}.contains(brand)) {
      return brand;
    }
    if (!audio && <String>{'m4v', 'f4v'}.contains(brand)) {
      return brand;
    }
    if (brand == 'qt') return 'mov';
    if (brand.startsWith('3gp')) return '3gp';
    if (brand.startsWith('3g2')) return '3g2';
    return 'mp4';
  }
}

/// Header-only ISO BMFF parser for files up to 8 GiB.
final class SteganographyIsoBmffFileParser {
  const SteganographyIsoBmffFileParser();

  Future<SteganographyIsoBmffFileCarrier> parse(
    SteganographyIsoBmffFileSource source, {
    required ToolboxSteganographyMediaKind mediaKind,
  }) async {
    final handle = await source.file.open(mode: FileMode.read);
    try {
      final budget = _ScanBudget(
        SteganographyLimits.maxMp4StructureBoxScanCount,
      );
      final boxes = await _readBoxes(
        handle,
        0,
        source.length,
        budget,
        maxBoxes: SteganographyLimits.maxMp4TopLevelBoxes,
      );
      final ftyp = boxes.where((box) => box.type == 'ftyp').toList();
      if (ftyp.length != 1 || ftyp.single.offset != 0) {
        throw _unsupported(mediaKind);
      }
      final major = await _readAscii(handle, ftyp.single.dataOffset, 4);
      if (major.trim().isEmpty) throw _unsupported(mediaKind);
      final handlers = await _readHandlers(handle, boxes, budget, mediaKind);
      final required = mediaKind == ToolboxSteganographyMediaKind.audio
          ? 'soun'
          : 'vide';
      if (!handlers.contains(required) ||
          !boxes.any((box) => box.type == 'mdat' && box.dataLength > 0)) {
        throw _unsupported(mediaKind);
      }
      return SteganographyIsoBmffFileCarrier(
        source: source,
        majorBrand: major,
        boxes: List<SteganographyIsoBmffBox>.unmodifiable(boxes),
        handlerTypes: Set<String>.unmodifiable(handlers),
        structureEntriesScanned: budget.used,
      );
    } finally {
      await handle.close();
    }
  }

  Future<List<SteganographyIsoBmffBox>> _readBoxes(
    RandomAccessFile handle,
    int start,
    int end,
    _ScanBudget budget, {
    int? maxBoxes,
  }) async {
    final boxes = <SteganographyIsoBmffBox>[];
    var offset = start;
    while (offset < end) {
      if (maxBoxes != null && boxes.length >= maxBoxes) {
        throw const ToolboxSteganographyException(
          'ISO BMFF carrier structure is too complex.',
          code: ToolboxSteganographyErrorCode.resourceLimit,
        );
      }
      final box = await _readBox(handle, offset, end, budget);
      boxes.add(box);
      offset = box.end;
    }
    if (offset != end) throw _unsupportedForParser();
    return boxes;
  }

  Future<SteganographyIsoBmffBox> _readBox(
    RandomAccessFile handle,
    int offset,
    int end,
    _ScanBudget budget,
  ) async {
    if (end - offset < 8) throw _unsupportedForParser();
    budget.consume();
    await handle.setPosition(offset);
    final header = await handle.read(16);
    if (header.length < 8) throw _unsupportedForParser();
    final size32 = readUint32BigEndian(header, 0);
    final type = _asciiBytes(header, 4, 8);
    if (type.trim().isEmpty) throw _unsupportedForParser();
    var headerLength = 8;
    var size = size32;
    if (size32 == 1) {
      if (header.length < 16) throw _unsupportedForParser();
      size = readUint64BigEndian(header, 8);
      headerLength = 16;
    } else if (size32 == 0) {
      size = end - offset;
    }
    if (size < headerLength || size > end - offset) {
      throw _unsupportedForParser();
    }
    return SteganographyIsoBmffBox(
      offset: offset,
      size: size,
      type: type,
      dataOffset: offset + headerLength,
    );
  }

  Future<Set<String>> _readHandlers(
    RandomAccessFile handle,
    List<SteganographyIsoBmffBox> boxes,
    _ScanBudget budget,
    ToolboxSteganographyMediaKind kind,
  ) async {
    final moov = boxes.where((box) => box.type == 'moov').toList();
    if (moov.length != 1) throw _unsupported(kind);
    final tracks = await _readBoxes(
      handle,
      moov.single.dataOffset,
      moov.single.end,
      budget,
    );
    final handlers = <String>{};
    for (final track in tracks.where((box) => box.type == 'trak')) {
      final children = await _readBoxes(
        handle,
        track.dataOffset,
        track.end,
        budget,
      );
      final mdia = children.where((box) => box.type == 'mdia').toList();
      if (mdia.length != 1) throw _unsupported(kind);
      final media = await _readBoxes(
        handle,
        mdia.single.dataOffset,
        mdia.single.end,
        budget,
      );
      final hdlr = media.where((box) => box.type == 'hdlr').toList();
      if (hdlr.length != 1 || hdlr.single.dataLength < 12) {
        throw _unsupported(kind);
      }
      handlers.add(await _readAscii(handle, hdlr.single.dataOffset + 8, 4));
    }
    return handlers;
  }

  Future<String> _readAscii(
    RandomAccessFile handle,
    int offset,
    int count,
  ) async {
    await handle.setPosition(offset);
    final bytes = await handle.read(count);
    if (bytes.length != count ||
        bytes.any((byte) => byte < 0x20 || byte > 0x7e)) {
      throw _unsupportedForParser();
    }
    return ascii.decode(bytes);
  }

  String _asciiBytes(List<int> bytes, int start, int end) {
    if (bytes.length < end) return '';
    final value = bytes.sublist(start, end);
    return value.any((byte) => byte < 0x20 || byte > 0x7e)
        ? ''
        : ascii.decode(value);
  }

  ToolboxSteganographyException _unsupported(
    ToolboxSteganographyMediaKind kind,
  ) => ToolboxSteganographyException(
    kind == ToolboxSteganographyMediaKind.audio
        ? 'Unsupported audio format.'
        : 'Unsupported video format.',
  );

  ToolboxSteganographyException _unsupportedForParser() =>
      const ToolboxSteganographyException(
        'ISO BMFF carrier is damaged or incomplete.',
      );
}

final class _ScanBudget {
  _ScanBudget(this.maximum);
  final int maximum;
  int used = 0;
  void consume() {
    used += 1;
    if (used > maximum) {
      throw const ToolboxSteganographyException(
        'ISO BMFF carrier structure is too complex.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }
}
