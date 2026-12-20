import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../../../../core/encoding/utf16_prefix.dart';
import '../service/veracrypt_policy.dart'
    show veracryptMaxFat32LongFileNameUnits;
import 'veracrypt_fat32_errors.dart';

@internal
class VeraCryptFatNamePlan {
  const VeraCryptFatNamePlan({
    required this.displayName,
    required this.shortNameBytes,
    required this.longNameUnits,
  });

  final String displayName;
  final Uint8List shortNameBytes;
  final List<int> longNameUnits;

  int get lfnSlotCount => (longNameUnits.length + 12) ~/ 13;
  int get slotCount => lfnSlotCount + 1;
  bool get hasLongName => longNameUnits.isNotEmpty;

  String get shortDisplayName {
    final base = String.fromCharCodes(shortNameBytes.sublist(0, 8)).trimRight();
    final extension = String.fromCharCodes(shortNameBytes.sublist(8, 11))
        .trimRight();
    return extension.isEmpty ? base : '$base.$extension';
  }
}

@internal
class VeraCryptFatNamePlanner {
  static final RegExp _invalidLongNameCharacters = RegExp(
    r'[\x00-\x1f"*/:<>?\\|]',
  );
  static final RegExp _shortNameCharacters = RegExp(
    r"^[A-Z0-9!#$%&'()\-@^_`{}~]+$",
  );

  VeraCryptFatNamePlan plan({
    required String requestedName,
    required Set<String> occupiedShortNames,
  }) {
    _validateLongName(requestedName);
    final canonical = _canonicalShortName(requestedName);
    final canUseCanonical =
        canonical != null &&
        !occupiedShortNames.contains(canonical.toUpperCase());
    final shortDisplay = canUseCanonical
        ? canonical
        : _allocateAlias(requestedName, occupiedShortNames);
    final shortBytes = _encodeShortName(shortDisplay);
    final needsLongName = requestedName != shortDisplay;
    return VeraCryptFatNamePlan(
      displayName: requestedName,
      shortNameBytes: shortBytes,
      longNameUnits: needsLongName ? requestedName.codeUnits : const <int>[],
    );
  }

  void _validateLongName(String name) {
    if (name.isEmpty ||
        name == '.' ||
        name == '..' ||
        name.length > veracryptMaxFat32LongFileNameUnits ||
        name.endsWith(' ') ||
        name.endsWith('.') ||
        _invalidLongNameCharacters.hasMatch(name)) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.invalidName,
      );
    }
    for (final unit in name.codeUnits) {
      if (unit >= 0xd800 && unit <= 0xdbff) {
        continue;
      }
      if (unit >= 0xdc00 && unit <= 0xdfff) {
        continue;
      }
      if (unit == 0xffff) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.invalidName,
        );
      }
    }
  }

  String? _canonicalShortName(String requestedName) {
    final dot = requestedName.lastIndexOf('.');
    final base = dot <= 0 ? requestedName : requestedName.substring(0, dot);
    final extension = dot <= 0 ? '' : requestedName.substring(dot + 1);
    if (base.isEmpty ||
        base.length > 8 ||
        extension.length > 3 ||
        !_shortNameCharacters.hasMatch(base) ||
        (extension.isNotEmpty && !_shortNameCharacters.hasMatch(extension))) {
      return null;
    }
    return extension.isEmpty ? base : '$base.$extension';
  }

  String _allocateAlias(String requestedName, Set<String> occupied) {
    final dot = requestedName.lastIndexOf('.');
    final rawBase = dot <= 0 ? requestedName : requestedName.substring(0, dot);
    final rawExtension = dot <= 0 ? '' : requestedName.substring(dot + 1);
    final base = _sanitizeShortPart(rawBase, fallback: 'FILE');
    final sanitizedExtension = _sanitizeShortPart(rawExtension);
    final extension = sanitizedExtension.substring(
      0,
      sanitizedExtension.length.clamp(0, 3),
    );
    for (var suffix = 1; suffix <= 999999; suffix += 1) {
      final marker = '~$suffix';
      final prefixLength = (8 - marker.length).clamp(1, 6);
      final aliasBase =
          '${base.substring(0, base.length.clamp(0, prefixLength))}$marker';
      final candidate = extension.isEmpty ? aliasBase : '$aliasBase.$extension';
      if (!occupied.contains(candidate.toUpperCase())) {
        return candidate;
      }
    }
    throw const ToolboxVeraCryptFat32Exception(
      ToolboxVeraCryptFat32ErrorCode.directoryFull,
      'could not allocate a unique FAT short name',
    );
  }

  String _sanitizeShortPart(String value, {String fallback = ''}) {
    final output = StringBuffer();
    for (final rune in value.toUpperCase().runes) {
      final character = String.fromCharCode(rune);
      if (_shortNameCharacters.hasMatch(character)) {
        output.write(character);
      }
    }
    final result = output.toString();
    return result.isEmpty ? fallback : result;
  }

  Uint8List _encodeShortName(String displayName) {
    final dot = displayName.lastIndexOf('.');
    final base = dot < 0 ? displayName : displayName.substring(0, dot);
    final extension = dot < 0 ? '' : displayName.substring(dot + 1);
    final bytes = Uint8List.fromList(List<int>.filled(11, 0x20));
    bytes.setRange(0, base.length, base.codeUnits);
    bytes.setRange(8, 8 + extension.length, extension.codeUnits);
    if (bytes[0] == 0xe5) {
      bytes[0] = 0x05;
    }
    return bytes;
  }
}

/// Allocates a sibling-unique display name by appending " (n)" before the
/// extension until [occupiedFoldedNames] (already upper-cased) no longer
/// contains the candidate. Used by import keep-both policy and replace-with-
/// rename so both flows share one deconfliction convention.
@internal
String veracryptAllocateUniqueDisplayName(
  String requested,
  Iterable<String> occupiedFoldedNames,
) {
  final dot = requested.lastIndexOf('.');
  final hasExtension = dot > 0 && dot < requested.length - 1;
  final stem = hasExtension ? requested.substring(0, dot) : requested;
  final extension = hasExtension ? requested.substring(dot) : '';
  for (var suffix = 2; suffix <= 9999; suffix += 1) {
    final marker = ' ($suffix)';
    final limit = veracryptMaxFat32LongFileNameUnits - marker.length;
    final keepExtension = extension.length <= limit - 2;
    final tail = keepExtension ? extension : '';
    final prefix = utf16Prefix(
      keepExtension ? stem : requested,
      limit - tail.length,
    );
    final candidate = '$prefix$marker$tail';
    if (!occupiedFoldedNames.contains(candidate.toUpperCase())) {
      return candidate;
    }
  }
  throw const ToolboxVeraCryptFat32Exception(
    ToolboxVeraCryptFat32ErrorCode.nameConflict,
    'could not allocate a unique FAT display name',
  );
}

@internal
int veracryptFatShortNameChecksum(Uint8List shortNameBytes) {
  var sum = 0;
  for (final byte in shortNameBytes) {
    sum = (((sum & 1) << 7) | (sum >> 1)) + byte;
    sum &= 0xff;
  }
  return sum;
}

@internal
List<Uint8List> veracryptFatEncodeLfnSlots(VeraCryptFatNamePlan plan) {
  if (!plan.hasLongName) {
    return const <Uint8List>[];
  }
  final checksum = veracryptFatShortNameChecksum(plan.shortNameBytes);
  final padded = <int>[...plan.longNameUnits];
  if (padded.length % 13 != 0) {
    padded.add(0);
    while (padded.length % 13 != 0) {
      padded.add(0xffff);
    }
  }
  final slots = <Uint8List>[];
  final count = padded.length ~/ 13;
  for (var ordinal = count; ordinal >= 1; ordinal -= 1) {
    final units = padded.sublist((ordinal - 1) * 13, ordinal * 13);
    slots.add(_encodeLfnSlot(units, ordinal, count, checksum));
  }
  return slots;
}

Uint8List _encodeLfnSlot(
  List<int> units,
  int ordinal,
  int total,
  int checksum,
) {
  final bytes = Uint8List.fromList(List<int>.filled(32, 0xff));
  bytes[0] = ordinal | (ordinal == total ? 0x40 : 0);
  bytes[11] = 0x0f;
  bytes[12] = 0;
  bytes[13] = checksum;
  bytes[26] = 0;
  bytes[27] = 0;
  const positions = <int>[1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
  for (var index = 0; index < positions.length; index += 1) {
    final value = units[index];
    bytes[positions[index]] = value & 0xff;
    bytes[positions[index] + 1] = (value >> 8) & 0xff;
  }
  return bytes;
}
