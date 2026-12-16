import 'dart:typed_data';

/// Physical location of a directory entry inside the decrypted FAT volume.
///
/// The parser keeps this metadata separate from the user-visible name so a
/// writer can update a file without retaining a whole decrypted filesystem
/// image. Offsets are relative to the start of the VeraCrypt encrypted data
/// area. [slotOffsets] contains the LFN slots followed by the short entry.
class ToolboxVeraCryptFat32EntryLocation {
  const ToolboxVeraCryptFat32EntryLocation({
    required this.directoryCluster,
    required this.shortEntryOffset,
    required this.slotOffsets,
  });

  /// Fixed-root directories use 0; FAT32 subdirectories use their first
  /// cluster.
  final int directoryCluster;

  /// Offset of the short 8.3 entry in the decrypted data area.
  final int shortEntryOffset;

  /// Physical offsets for all LFN slots and the short entry in on-disk order.
  final List<int> slotOffsets;

  int get slotCount => slotOffsets.length;

  int get firstSlotOffset =>
      slotOffsets.isEmpty ? shortEntryOffset : slotOffsets.first;
}

class ToolboxVeraCryptFat32Entry {
  const ToolboxVeraCryptFat32Entry({
    required this.name,
    required this.longName,
    required this.isDirectory,
    required this.size,
    required this.firstCluster,
    this.attributes = 0x20,
    this.location,
  });

  /// Best short (8.3) name, never empty.
  final String name;

  /// Long file name when present; empty when the entry only has an 8.3 name.
  final String longName;

  /// Display name: the long name when available, otherwise the short name.
  String get displayName => longName.isNotEmpty ? longName : name;

  /// File name safe to pass to platform save dialogs and fallback export paths.
  String get safeExportName => _sanitizeFat32ExportFileName(displayName);

  final bool isDirectory;
  final int size;
  final int firstCluster;

  /// Raw FAT directory attributes. The value is retained for safe mutation
  /// decisions; callers should use [isReadOnly] rather than testing bits.
  final int attributes;

  /// Physical directory-entry location, present for entries returned by a
  /// live volume listing and absent on synthetic/test-only entries.
  final ToolboxVeraCryptFat32EntryLocation? location;

  bool get isReadOnly => (attributes & 0x01) != 0;
}

String _sanitizeFat32ExportFileName(String rawName) {
  const fallback = 'fat_file';
  final source = rawName.trim();
  if (source.isEmpty) {
    return fallback;
  }

  var sanitized = _filterFat32ExportNameCharacters(source);
  sanitized = sanitized.trim().replaceAll(RegExp(r'[. ]+$'), '');
  for (final codePoint in _fat32InvisibleNameCodePoints) {
    sanitized = sanitized.replaceAll(String.fromCharCode(codePoint), '');
  }
  if (sanitized.isEmpty || sanitized == '.' || sanitized == '..') {
    return fallback;
  }
  return _avoidReservedWindowsFat32Name(sanitized);
}

String _filterFat32ExportNameCharacters(String source) {
  final buffer = StringBuffer();
  var previousWasReplacement = false;
  for (final rune in source.runes) {
    final forbidden =
        rune < 0x20 ||
        (rune >= 0x7f && rune <= 0x9f) ||
        rune == 0x22 || // "
        rune == 0x2a || // *
        rune == 0x2f || // /
        rune == 0x3a || // :
        rune == 0x3c || // <
        rune == 0x3e || // >
        rune == 0x3f || // ?
        rune == 0x5c || // \
        rune == 0x7c; // |
    if (forbidden) {
      if (!previousWasReplacement) {
        buffer.write('_');
      }
      previousWasReplacement = true;
      continue;
    }
    buffer.writeCharCode(rune);
    previousWasReplacement = false;
  }
  return buffer.toString();
}

String _avoidReservedWindowsFat32Name(String sanitized) {
  final baseName = sanitized.split('.').first.toUpperCase();
  const reservedWindowsNames = <String>{
    'CON',
    'PRN',
    'AUX',
    'NUL',
    'COM1',
    'COM2',
    'COM3',
    'COM4',
    'COM5',
    'COM6',
    'COM7',
    'COM8',
    'COM9',
    'LPT1',
    'LPT2',
    'LPT3',
    'LPT4',
    'LPT5',
    'LPT6',
    'LPT7',
    'LPT8',
    'LPT9',
  };
  if (reservedWindowsNames.contains(baseName)) {
    final dot = sanitized.indexOf('.');
    sanitized = dot <= 0
        ? '${sanitized}_'
        : '${sanitized.substring(0, dot)}_${sanitized.substring(dot)}';
  }
  return sanitized;
}

// Bidirectional controls and zero-width characters can disguise extensions.
const Set<int> _fat32InvisibleNameCodePoints = <int>{
  0x200b,
  0x200c,
  0x200d,
  0x200e,
  0x200f,
  0x202a,
  0x202b,
  0x202c,
  0x202d,
  0x202e,
  0x2066,
  0x2067,
  0x2068,
  0x2069,
  0xfeff,
  0x00ad,
};

/// Outcome of a directory listing over a FAT volume.
class ToolboxVeraCryptFat32DirectoryResult {
  const ToolboxVeraCryptFat32DirectoryResult({
    required this.entries,
    required this.notes,
  });

  final List<ToolboxVeraCryptFat32Entry> entries;
  final List<String> notes;
}

/// Outcome of a read-only file read over a FAT volume.
class ToolboxVeraCryptFat32FileResult {
  const ToolboxVeraCryptFat32FileResult({
    required this.entry,
    required this.bytes,
    required this.notes,
    required this.truncated,
  });

  final ToolboxVeraCryptFat32Entry entry;
  final Uint8List bytes;
  final List<String> notes;

  /// True when the file exceeded the bounded FAT read limit and was clipped.
  final bool truncated;

  /// Export name that makes clipped reads explicit at the filesystem boundary.
  String get safeExportName =>
      truncated ? '${entry.safeExportName}.partial' : entry.safeExportName;
}

/// Summary returned by bounded chunked FAT file reads.
///
/// Chunk buffers passed to the consumer are best-effort overwritten as soon as
/// the consumer future completes. Consumers that need to retain data must copy
/// it explicitly. This keeps preview hashing and file export from retaining a
/// second whole-file plaintext buffer on memory-constrained devices.
class ToolboxVeraCryptFat32FileStreamResult {
  const ToolboxVeraCryptFat32FileStreamResult({
    required this.entry,
    required this.bytesRead,
    required this.sha256,
    required this.notes,
    required this.truncated,
  });

  final ToolboxVeraCryptFat32Entry entry;
  final int bytesRead;
  final String sha256;
  final List<String> notes;
  final bool truncated;

  String get safeExportName =>
      truncated ? '${entry.safeExportName}.partial' : entry.safeExportName;
}

/// Provisional plaintext export transaction for a FAT file.
///
/// The destination must not exist. Data is first written to an exclusively
/// created random sibling and is renamed only after the caller has validated
/// the streamed digest and length. [abort] is idempotent and removes an
/// uncommitted pending file after closing its handle.
///
/// Dart IO has no portable rename-no-replace primitive. The destination is
/// checked both when the transaction begins and immediately before rename, so
/// an already-present or detected concurrent target is never deliberately
/// removed. A final check/rename race still exists on platforms without a
/// rename-no-replace primitive; a racing process or kernel/root attacker
